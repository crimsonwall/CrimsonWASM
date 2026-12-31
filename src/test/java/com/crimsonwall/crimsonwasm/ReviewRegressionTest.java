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
package com.crimsonwall.crimsonwasm;

import static com.crimsonwall.crimsonwasm.Fixtures.dataModule;
import static com.crimsonwall.crimsonwasm.Fixtures.message;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.capture.CaptureJob;
import com.crimsonwall.crimsonwasm.capture.Effects;
import com.crimsonwall.crimsonwasm.capture.Intake;
import com.crimsonwall.crimsonwasm.engine.WasmEngine;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.WasmString;
import com.crimsonwall.crimsonwasm.osv.OsvTransport;
import com.crimsonwall.crimsonwasm.store.Exporter;
import com.crimsonwall.crimsonwasm.store.Inventory;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.Masker;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import com.crimsonwall.crimsonwasm.store.ModuleState;
import com.crimsonwall.crimsonwasm.store.SecretRules;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.stream.Collectors;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Tests for the review findings that need the full core. */
class ReviewRegressionTest {

    private static final String URL = "https://crimsonwall.com/crimson-app.wasm";
    private static final String BODY = "CWKEYBODYCWKEYBODYCWKEYBODY";
    private static final String PEM =
            "-----BEGIN PRIVATE KEY-----\n" + BODY + "\n" + BODY + "\n-----END PRIVATE KEY-----";
    private static final String CARGO =
            "/c/registry/src/index.crates.io-6f17d22bba15001f/crimson-lib-1.2.3/src/lib.rs";

    @TempDir Path home;

    private final List<String> events = new ArrayList<>();
    private WasmCore core;

    private WasmCore create(OsvTransport transport) {
        Effects effects =
                new Effects() {
                    @Override
                    public void located(
                            ModuleEntry e, Location l, CaptureJob j, Inventory.Added a) {
                        events.add(a.name());
                    }

                    @Override
                    public void analysed(
                            ModuleEntry e, AnalysisResult r, byte[] d, CaptureJob j) {
                        events.add("ANALYSED");
                    }
                };
        core = new WasmCore(home, effects, id -> null, transport);
        return core;
    }

    private WasmCore create() {
        return create(
                (url, body) -> {
                    throw new IOException("CW-no network");
                });
    }

    @AfterEach
    void tearDown() {
        core.shutdown();
    }

    private String capture(byte[] data, int historyId) throws Exception {
        core.offer(Intake.probe(message(URL, 200, data), historyId, "test", core::knowsUrl));
        assertTrue(core.worker().awaitIdle(30_000));
        return WasmEngine.sha256(data);
    }

    /** Returns all text that the masked views and exports show. */
    private String shown(String sha) throws Exception {
        byte[] data = core.bytes(sha);
        Masker masker = core.masker(sha, data);
        StringWriter csv = new StringWriter();
        Exporter.csv(csv, core.analysis(sha).strings(), masker, false);
        String strings =
                core.getStrings(sha, 0, 10_000, false).stream()
                        .map(m -> String.valueOf(m.get("value")))
                        .collect(Collectors.joining("\n"));
        return csv
                + strings
                + core.decodedText(sha, false)
                + core.getFindings(sha, false)
                + Exporter.json(core.inventory().get(sha), masker, data, false);
    }

    @Test
    void hidesTheBodyOfAPrivateKey() throws Exception {
        create();
        // One key with real line ends, one with escapes, and one in separate segments.
        String sha =
                capture(
                        dataModule(
                                PEM,
                                "{\"k\":\"" + PEM.replace("\n", "\\n") + "\"}",
                                "-----BEGIN RSA PRIVATE KEY-----",
                                "CWSPLITBODYCWSPLITBODY",
                                "-----END RSA PRIVATE KEY-----",
                                "crimson-after-the-key"),
                        1);
        String text = shown(sha);
        assertFalse(text.contains("CWKEYBODY"), text);
        assertFalse(text.contains("CWSPLITBODY"), text);
        assertTrue(core.decodedText(sha, false).contains("crimson-after-the-key"));
        assertTrue(core.decodedText(sha, true).contains("CWSPLITBODY"));
    }

    @Test
    void hidesSecretsAfterTheFindingLimit() throws Exception {
        create();
        String[] texts = new String[130];
        for (int i = 0; i < texts.length; i++) {
            texts[i] = "password=CWpasswordvalue" + (1000 + i) + "end";
        }
        String sha = capture(dataModule(texts), 1);
        assertTrue(core.inventory().get(sha).findings().size() < texts.length);
        assertFalse(shown(sha).contains("CWpasswordvalue1"));
    }

    @Test
    void aUserRuleHidesTextInDebugContext() throws Exception {
        create();
        core.rules().set(SecretRules.parse("crimson-rule\thigh\tCW-own-\\d+"), Set.of());
        String sha = capture(dataModule("panicked at CW-own-123456 here"), 1);
        List<Finding> debug =
                core.inventory().get(sha).findings().stream()
                        .filter(f -> f.category() == FindingCategory.DEBUG)
                        .toList();
        assertFalse(debug.isEmpty());
        debug.forEach(f -> assertFalse(f.detail().contains("CW-own-123456"), f.detail()));
    }

    @Test
    void theUserCanTurnOnARuleThatIsOffByDefault() throws Exception {
        create();
        core.rules().set(List.of(), Set.of(), Set.of("email"));
        assertEquals(Set.of("email"), new SecretRules(home).enabledBuiltIn());
        String sha = capture(dataModule("contact crimson@crimsonwall.com now"), 1);
        assertTrue(
                core.inventory().get(sha).findings().stream()
                        .anyMatch(f -> "email".equals(f.ruleId())));
    }

    @Test
    void aSessionChangeDuringTheAnalysisWritesNothing() throws Exception {
        // The lookup runs between the analysis and the first write.
        create(
                (url, body) -> {
                    core.sessionClosing();
                    return "{\"results\":[{}]}";
                });
        core.settings().setOsvEnabled(true);
        capture(dataModule(CARGO), 1);
        assertEquals(0, core.inventory().size());
        assertEquals(List.of(), events);
        assertFalse(core.knowsUrl(URL));
    }

    @Test
    void aNewAnalysisOfAFailedModuleKeepsItsWarningsAndFindings() throws Exception {
        create((url, body) -> "{\"results\":[{\"vulns\":[{\"id\":\"CW-OSV-1\"}]}]}");
        core.settings().setOsvEnabled(true);
        byte[] data = dataModule(CARGO);
        String sha = capture(data, 1);
        core.inventory()
                .update(
                        sha,
                        m -> {
                            m.setState(ModuleState.FAILED);
                            m.setFindings(List.of());
                        });
        core.offer(Intake.probe(message(URL, 206, data), 2, "test", core::knowsUrl));
        assertTrue(core.worker().awaitIdle(30_000));
        ModuleEntry entry = core.inventory().get(sha);
        assertTrue(entry.partial());
        assertTrue(entry.warnings().contains(Msg.get("warning.partial")));
        assertTrue(entry.findings().stream().anyMatch(f -> "osv".equals(f.ruleId())));
    }

    @Test
    void masksAStringThatHoldsOnlyAPartOfASecret() {
        create();
        Masker masker =
                new Masker(List.of(Fixtures.secret(0, Fixtures.SECRET.length())), null);
        WasmString part = new WasmString(Fixtures.SECRET.substring(0, 14), 0, "data", "ascii");
        assertFalse(masker.mask(part).contains("crimson-se"));
    }
}
