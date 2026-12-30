/*
 * CrimsonWasm - WebAssembly analysis for ZAP.
 *
 * Renico Koen / Crimson Wall / 2026.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package com.crimsonwall.crimsonwasm.engine;

import static com.crimsonwall.crimsonwasm.engine.ModuleBuilder.buf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.CustomSection;
import com.crimsonwall.crimsonwasm.model.Limits;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import java.time.Duration;
import java.util.Arrays;
import java.util.Map;
import java.util.Random;
import org.junit.jupiter.api.Test;

/** Tests the module parser. */
class ParserTest {

    private final WasmEngine engine = new WasmEngine();

    /** Analyses with default options. */
    private AnalysisResult analyze(byte[] data) {
        return engine.analyze(data, AnalysisOptions.defaults());
    }

    /** Gets the fields of a custom section. */
    private Map<String, String> fields(AnalysisResult r, String name) {
        return r.customSections().stream()
                .filter(c -> c.name().equals(name))
                .map(CustomSection::fields)
                .findFirst()
                .orElseThrow();
    }

    /** Checks all section types. */
    @Test
    void readsEachSectionType() {
        AnalysisResult r = analyze(ModuleBuilder.full());
        assertFalse(r.partial(), r.warnings().toString());
        assertEquals(ModuleKind.WASM, r.kind());
        assertEquals(1, r.wasmVersion());
        assertEquals(4, r.imports().size());
        assertEquals("(i32, i32) -> (i32)", analyze(ModuleBuilder.full()).exports().get(0).signature());
        assertEquals("min=2 max=10", r.imports().get(2).signature());
        assertEquals("mut i32", r.imports().get(3).signature());
        assertEquals(3, r.exports().size());
        assertEquals(2, r.functionCount());
        assertEquals(new Limits(2, 10), r.memory());
        assertEquals(new Limits(1, -1), r.table());
        assertEquals(2, r.startFunction());
        assertEquals(20, r.sections().size());
        assertEquals("crimson-mod", fields(r, "name").get("moduleName"));
        assertEquals("1", fields(r, "name").get("functionNames"));
        assertEquals("0.19.0", fields(r, "producers").get("processed-by.walrus"));
        assertEquals("+atomics, -simd", fields(r, "target_features").get("features"));
        assertEquals("crimson-app.debug.wasm", fields(r, "external_debug_info").get("url"));
        assertEquals("crimson", fields(r, "dylink.0").get("needed"));
        assertEquals("Rust", r.toolchain());
        assertEquals("data[0]", r.strings().stream()
                .filter(s -> s.value().equals("CW-data-string")).findFirst().orElseThrow().section());
    }

    /** Checks the function list. */
    @Test
    void listsFunctionsWithNames() {
        var functions = engine.functions(ModuleBuilder.full());
        assertEquals(2, functions.size());
        assertEquals(1, functions.get(0).index());
        assertEquals("crimson_add", functions.get(0).name());
        assertEquals("crimson_run", functions.get(1).name());
        assertEquals("(i32, i32) -> (i32)", functions.get(0).signature());
    }

    /** A header alone is a valid module. */
    @Test
    void readsEmptyModule() {
        AnalysisResult r = analyze(new ModuleBuilder().build());
        assertFalse(r.partial());
        assertEquals(0, r.sections().size());
        assertEquals("unknown", r.toolchain());
        assertEquals(new Limits(0, -1), r.memory());
    }

    /** An unknown section gives a warning. */
    @Test
    void keepsUnknownSection() {
        byte[] data = new ModuleBuilder().section(42, buf().b(1, 2, 3)).build();
        AnalysisResult r = analyze(data);
        assertEquals("unknown_42", r.sections().get(0).name());
        assertTrue(r.warnings().stream().anyMatch(w -> w.contains("unknown section")));
    }

    /** Bad headers give a partial result. */
    @Test
    void handlesBadHeaders() {
        assertTrue(analyze(null).partial());
        assertTrue(analyze(new byte[0]).partial());
        assertTrue(analyze(new byte[] {0, 'a', 's', 'm', 9, 0, 0, 0}).partial());
        AnalysisResult component = analyze(new byte[] {0, 'a', 's', 'm', 13, 0, 1, 0});
        assertTrue(component.warnings().get(0).contains("component"));
    }

    /** False lengths must not allocate memory. */
    @Test
    void rejectsLongAndFalseLengths() {
        // A section length with six LEB128 bytes is too long.
        byte[] longLeb = {0, 'a', 's', 'm', 1, 0, 0, 0, 1, -128, -128, -128, -128, -128, 0};
        assertTrue(analyze(longLeb).partial());
        // A section that claims 4 GB.
        byte[] huge = {0, 'a', 's', 'm', 1, 0, 0, 0, 1, -1, -1, -1, -1, 15, 0};
        assertTrue(analyze(huge).partial());
        // A count of 4 billion items must not allocate memory.
        byte[] count = new ModuleBuilder().section(1, buf().u(0xFFFFFFFFL)).build();
        assertTrue(analyze(count).partial());
    }

    /** Cuts the module at each byte. */
    @Test
    void parsesCutModules() {
        byte[] full = ModuleBuilder.full();
        for (int length = 0; length <= full.length; length++) {
            byte[] cut = Arrays.copyOf(full, length);
            assertNotNull(analyze(cut));
            engine.functionWat(cut, 1);
            engine.functionWat(cut, 2);
            engine.moduleWat(cut);
            engine.functions(cut);
        }
    }

    /** Random bytes must not cause a failure. */
    @Test
    void survivesRandomChanges() {
        byte[] full = ModuleBuilder.full();
        Random random = new Random(60700);
        AnalysisOptions options = new AnalysisOptions(4, true, 1000, 2000, 1 << 20);
        assertTimeoutPreemptively(
                Duration.ofSeconds(120),
                () -> {
                    for (int i = 0; i < 4000; i++) {
                        byte[] copy = full.clone();
                        for (int n = random.nextInt(8); n >= 0; n--) {
                            int at = 8 + random.nextInt(copy.length - 8);
                            copy[at] = (byte) random.nextInt(256);
                        }
                        AnalysisResult r = engine.analyze(copy, options);
                        assertFalse(
                                r.warnings().stream().anyMatch(w -> w.contains("analysis failed")),
                                r.warnings().toString());
                        assertFalse(engine.functionWat(copy, 1).contains("cannot show"));
                        engine.moduleWat(copy);
                    }
                });
    }

    /** No time gives a partial result. */
    @Test
    void stopsAtTheTimeBudget() {
        AnalysisResult r =
                engine.analyze(ModuleBuilder.full(), new AnalysisOptions(6, false, 100, 0, 1 << 20));
        assertTrue(r.partial());
    }

    /** A large module is not analysed. */
    @Test
    void refusesModuleAboveLimit() {
        AnalysisResult r =
                engine.analyze(ModuleBuilder.full(), new AnalysisOptions(6, false, 100, 1000, 10));
        assertTrue(r.partial());
        assertEquals(0, r.sections().size());
    }

    /** Checks the text record. */
    @Test
    void buildsDerivedText() {
        AnalysisResult r = analyze(ModuleBuilder.full());
        String text = engine.buildDerivedText(r, 1_000_000);
        assertTrue(text.contains("sha256: " + r.sha256()));
        assertTrue(text.contains("import: env.crimson_log func"));
        assertTrue(text.contains("CW-data-string"));
        assertEquals(10, engine.buildDerivedText(r, 10).length());
        assertEquals("", engine.buildDerivedText(r, -1));
        assertEquals("", engine.buildDerivedText(null, 100));
    }
}
