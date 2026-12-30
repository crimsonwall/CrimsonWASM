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
package com.crimsonwall.crimsonwasm.store;

import static com.crimsonwall.crimsonwasm.Fixtures.SECRET;
import static com.crimsonwall.crimsonwasm.Fixtures.result;
import static com.crimsonwall.crimsonwasm.Fixtures.secret;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.Severity;
import com.crimsonwall.crimsonwasm.model.WasmString;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class MaskingAndRulesTest {

    @TempDir Path home;

    private final byte[] data = ("key=" + SECRET + ";").getBytes(StandardCharsets.UTF_8);

    @Test
    void masksTheValueOfASecretRange() {
        Masker masker = new Masker(List.of(secret(4, SECRET.length())), data);
        assertFalse(masker.mask("x " + SECRET + " y").contains(SECRET));
        WasmString cut = new WasmString(SECRET.substring(0, 10), 4, "data", "ascii");
        assertFalse(masker.mask(cut).contains("crimson"));
    }

    @Test
    void readsUtf16Values() {
        byte[] wide = SECRET.getBytes(StandardCharsets.UTF_16LE);
        assertEquals(SECRET, Masker.reveal(secret(0, wide.length), wide));
    }

    @Test
    void masksKnownKeyFormatsWithoutAFinding() {
        String key = "AKIA" + "CWCRIMSON0000000";
        String url = "postgres://crimson:CW-password@crimsonwall.com/db";
        Masker masker = new Masker(List.of(), null);
        assertFalse(masker.mask(key).contains(key));
        assertFalse(masker.mask(url).contains("CW-password"));
    }

    @Test
    void runsUserRulesAndTurnsOffBuiltInRules() {
        SecretRules rules = new SecretRules(home);
        rules.set(
                SecretRules.parse("crimson-user\thigh\tCW-[a-z]+-secret-\\d+"),
                Set.of("crimson-rule"));
        List<Finding> findings =
                new SecretRules(home)
                        .apply(
                                result(
                                        data,
                                        List.of(
                                                new WasmString(
                                                        "key=" + SECRET, 0, "data", "ascii")),
                                        List.of(secret(4, SECRET.length()))));
        assertEquals(1, findings.size());
        assertEquals("user:crimson-user", findings.get(0).ruleId());
        assertEquals(Severity.HIGH, findings.get(0).severity());
        assertEquals(4, findings.get(0).offset());
        assertFalse(findings.get(0).maskedEvidence().contains(SECRET));
        assertEquals(SECRET, Masker.reveal(findings.get(0), data));
        assertThrows(
                IllegalArgumentException.class, () -> SecretRules.parse("crimson\thigh\t("));
    }

    @Test
    void exportsMaskByDefault() throws Exception {
        ModuleEntry entry = new ModuleEntry("a".repeat(64));
        entry.setName("../../crimson app.wasm");
        entry.setFindings(List.of(secret(4, SECRET.length())));
        Masker masker = new Masker(entry.findings(), data);
        assertFalse(Exporter.json(entry, masker, data, false).contains(SECRET));
        assertTrue(Exporter.json(entry, masker, data, true).contains(SECRET));
        StringWriter csv = new StringWriter();
        Exporter.csv(
                csv,
                List.of(new WasmString("=" + SECRET, 3, "data", "ascii")),
                masker,
                false);
        assertFalse(csv.toString().contains(SECRET));
        assertTrue(csv.toString().contains("\"'="));
    }

    @Test
    void fileNamesCannotLeaveTheFolder() {
        for (String url :
                List.of(
                        "https://crimsonwall.com/..%2f..%2fcrimson.wasm",
                        "https://crimsonwall.com/a/..",
                        "file:..\\..\\crimson",
                        "https://crimsonwall.com/" + "c".repeat(500))) {
            String name = Exporter.baseName(url);
            assertFalse(name.contains("/") || name.contains("\\") || name.startsWith("."), name);
            assertTrue(name.length() <= 64);
        }
    }
}
