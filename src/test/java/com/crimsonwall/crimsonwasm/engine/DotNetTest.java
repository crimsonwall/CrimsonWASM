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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.DotNetInfo;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.model.WasmString;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Random;
import org.junit.jupiter.api.Test;

/** Tests the .NET readers. */
class DotNetTest {

    private static final String USER = "CW-user AKIACWCWCWCWCWCWCWCW";

    private final WasmEngine engine = new WasmEngine();

    /** Analyses with default options. */
    private AnalysisResult analyze(byte[] data) {
        return engine.analyze(data, AnalysisOptions.defaults());
    }

    /** Compares the metadata of both file types. */
    private static void checkMetadata(AnalysisResult r, byte[] data) {
        DotNetInfo info = r.dotNet();
        assertTrue(info.valid(), r.warnings().toString());
        assertEquals("crimson-app", info.assemblyName());
        assertEquals("1.2.3.4", info.assemblyVersion());
        assertEquals("neutral", info.culture());
        assertEquals(".NETCoreApp,Version=v8.0", info.targetFramework());
        assertEquals(List.of("System.Runtime 8.0.0.0"), info.references());
        assertEquals(List.of(USER), info.userStrings());
        assertEquals(".NET", r.toolchain());
        assertTrue(r.versions().stream().anyMatch(v -> v.component().equals("System.Runtime")));
        List<WasmString> user =
                r.strings().stream().filter(s -> s.value().equals(USER)).toList();
        assertEquals(1, user.size(), r.strings().toString());
        assertEquals("#US", user.get(0).section());
        assertEquals('C', data[(int) user.get(0).offset()]);
        assertTrue(r.findings().stream().anyMatch(f -> f.ruleId().equals("aws-access-key")));
    }

    /** Reads a PE assembly. */
    @Test
    void readsDotNetDll() {
        byte[] data = DotNetBuilder.dll(USER);
        AnalysisResult r = analyze(data);
        assertEquals(ModuleKind.DOTNET_PE, r.kind());
        assertEquals(-1, r.dotNet().webcilVersion());
        assertTrue(r.sections().isEmpty() && r.imports().isEmpty() && r.exports().isEmpty());
        assertFalse(r.partial(), r.warnings().toString());
        checkMetadata(r, data);
        assertTrue(engine.buildDerivedText(r, 10_000).contains("assembly: crimson-app 1.2.3.4"));
    }

    /** Native files and programs are not accepted. */
    @Test
    void ignoresOtherPeFiles() {
        for (byte[] data :
                List.of(
                        DotNetBuilder.pe(USER, 0x2102, false),
                        DotNetBuilder.pe(USER, 0x0102, true),
                        Arrays.copyOf(DotNetBuilder.dll(USER), 100))) {
            AnalysisResult r = analyze(data);
            assertEquals(ModuleKind.UNKNOWN, r.kind());
            assertNull(r.dotNet());
        }
    }

    /** Reads a Webcil assembly. */
    @Test
    void readsWebcil() {
        byte[] payload = DotNetBuilder.payload(USER, 0);
        byte[] data = DotNetBuilder.wrapper(payload, payload.length, 0);
        AnalysisResult r = analyze(data);
        assertEquals(ModuleKind.DOTNET_WEBCIL, r.kind());
        assertEquals(0, r.dotNet().webcilVersion());
        assertFalse(r.partial(), r.warnings().toString());
        assertFalse(r.sections().isEmpty());
        checkMetadata(r, data);
        assertArrayEquals(payload, engine.webcilPayload(data));
        assertTrue(engine.functionWat(data, 0).contains("Webcil"));
    }

    /** Wrong sizes and versions are unsupported. */
    @Test
    void marksBadWebcilWrappers() {
        byte[] payload = DotNetBuilder.payload(USER, 0);
        for (byte[] data :
                List.of(
                        DotNetBuilder.wrapper(payload, payload.length + 100, 0),
                        DotNetBuilder.wrapper(payload, payload.length, 9),
                        DotNetBuilder.wrapper(DotNetBuilder.payload(USER, 7), payload.length, 0))) {
            AnalysisResult r = analyze(data);
            assertEquals(ModuleKind.DOTNET_WEBCIL, r.kind());
            assertFalse(r.dotNet().valid());
            assertTrue(r.partial());
            assertTrue(r.warnings().stream().anyMatch(w -> w.contains("Webcil")), r.warnings().toString());
        }
    }

    /** Two segments alone do not mean Webcil. */
    @Test
    void keepsNormalModuleWithTwoSegments() {
        byte[] data =
                new ModuleBuilder()
                        .data("CW-first".getBytes(StandardCharsets.UTF_8), "CW-second".getBytes(StandardCharsets.UTF_8))
                        .build();
        AnalysisResult r = analyze(data);
        assertEquals(ModuleKind.WASM, r.kind());
        assertNull(r.dotNet());
        assertNull(engine.webcilPayload(data));
    }

    /** Damaged files must not cause a failure. */
    @Test
    void survivesDamagedAssemblies() {
        byte[] dll = DotNetBuilder.dll(USER);
        byte[] payload = DotNetBuilder.payload(USER, 0);
        byte[] webcil = DotNetBuilder.wrapper(payload, payload.length, 0);
        AnalysisOptions options = new AnalysisOptions(6, false, 1000, 2000, 1 << 20);
        for (byte[] base : List.of(dll, webcil)) {
            for (int length = 0; length < base.length; length += 3) {
                assertNotNull(engine.analyze(Arrays.copyOf(base, length), options));
            }
            Random random = new Random(60700);
            for (int i = 0; i < 5000; i++) {
                byte[] copy = base.clone();
                for (int n = random.nextInt(6); n >= 0; n--) {
                    copy[random.nextInt(copy.length)] = (byte) random.nextInt(256);
                }
                AnalysisResult r = engine.analyze(copy, options);
                assertFalse(
                        r.warnings().stream().anyMatch(w -> w.contains("analysis failed")),
                        r.warnings().toString());
            }
        }
    }
}
