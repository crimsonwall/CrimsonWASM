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

import com.crimsonwall.crimsonwasm.alert.AlertFactory;
import com.crimsonwall.crimsonwasm.alert.AlertType;
import com.crimsonwall.crimsonwasm.capture.CaptureJob;
import com.crimsonwall.crimsonwasm.capture.Effects;
import com.crimsonwall.crimsonwasm.capture.Intake;
import com.crimsonwall.crimsonwasm.engine.WasmEngine;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.store.Exporter;
import com.crimsonwall.crimsonwasm.store.Inventory;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.Masker;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.io.IOException;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Assertions;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Tests for the findings of the third review. They use public methods only. */
class ThirdReviewRegressionTest {

    private static final String URL = "https://crimsonwall.com/crimson-app.wasm";
    private static final String BEGIN = "-----BEGIN PRIVATE KEY-----";
    private static final String END = "-----END PRIVATE KEY-----";
    private static final String FIRST = "CWFIRSTNLBODYCWFIRSTNLBODY";
    private static final String SECOND = "CWSECONDNLBODYCWSECONDNLBODY";

    @TempDir Path home;

    private WasmCore core;

    @BeforeEach
    void create() {
        Effects effects =
                new Effects() {
                    @Override
                    public void located(
                            ModuleEntry e, Location l, CaptureJob j, Inventory.Added a) {}

                    @Override
                    public void analysed(
                            ModuleEntry e, AnalysisResult r, byte[] d, CaptureJob j) {}
                };
        core =
                new WasmCore(
                        home,
                        effects,
                        id -> null,
                        (url, body) -> {
                            throw new IOException("CW-no network");
                        });
    }

    @AfterEach
    void tearDown() {
        core.shutdown();
    }

    private String capture(byte[] data) throws Exception {
        core.offer(Intake.probe(message(URL, 200, data), 1, "test", core::knowsUrl));
        assertTrue(core.worker().awaitIdle(60_000));
        return WasmEngine.sha256(data);
    }

    /** Returns all text of the masked outputs of one module. */
    private String shown(String sha) throws Exception {
        byte[] data = core.bytes(sha);
        Masker masker = core.masker(sha, data);
        StringWriter csv = new StringWriter();
        Exporter.csv(csv, core.analysis(sha).strings(), masker, false);
        ModuleEntry entry = core.inventory().get(sha);
        StringBuilder alerts = new StringBuilder();
        AlertFactory.build(entry, EnumSet.allOf(AlertType.class))
                .forEach(a -> alerts.append(a.getEvidence()).append(a.getOtherInfo()));
        return csv.toString()
                + core.getStrings(sha, 0, 10_000, false)
                + core.decodedText(sha, false)
                + core.getFindings(sha, false)
                + core.getModule(sha)
                + Exporter.json(entry, masker, data, false)
                + alerts;
    }

    private static String pem(String body) {
        return BEGIN + "\n" + body + "\n" + body + "\n" + END;
    }

    @Test
    void hidesTheBodyOfEveryPrivateKey() throws Exception {
        String sha = capture(dataModule(pem(FIRST), "crimson ".repeat(2_000), pem(SECOND)));
        String text = shown(sha);
        assertFalse(text.contains("CWFIRSTNL"));
        assertFalse(text.contains("CWSECONDNL"));
    }

    @Test
    void hidesKeysWhenTheKeyRuleIsOff() throws Exception {
        core.rules().set(List.of(), Set.of("private-key"));
        String sha = capture(dataModule(pem(FIRST), "crimson ".repeat(2_000), pem(SECOND)));
        assertFalse(shown(sha).contains("CWSECONDNL"));
    }

    @Test
    void hidesEveryCopyOfASecretAfterTheFindingLimit() throws Exception {
        List<String> texts = new ArrayList<>();
        for (int i = 0; i < 130; i++) {
            texts.add("password=CWvalue" + (1000 + i) + "abcdefgh");
        }
        // The last value also stands alone, where no rule matches.
        texts.add("crimson-copy CWvalue1129abcdefgh end");
        String sha = capture(dataModule(texts.toArray(String[]::new)));
        assertFalse(shown(sha).contains("CWvalue1129abcdefgh"));
    }

    @Test
    void hidesBase64SecretsAfterTheFindingLimit() throws Exception {
        List<String> texts = new ArrayList<>();
        String last = "";
        for (int i = 0; i < 130; i++) {
            String plain = "password=CWencoded" + (1000 + i) + "abcdefgh";
            last = Base64.getEncoder().encodeToString(plain.getBytes(StandardCharsets.US_ASCII));
            texts.add(last);
        }
        String sha = capture(dataModule(texts.toArray(String[]::new)));
        String text = shown(sha);
        assertFalse(text.contains(last));
        assertFalse(text.contains("CWencoded1129"));
    }

    @Test
    void aHeaderWithoutAKeyHidesNothingElse() throws Exception {
        String sha =
                capture(dataModule(BEGIN, "crimson-one-visible", "password", "crimson-two"));
        String strings = core.getStrings(sha, 0, 100, false).toString();
        assertTrue(strings.contains("crimson-one-visible"));
        assertTrue(strings.contains("value=password"));
        assertTrue(strings.contains("crimson-two"));
    }

    @Test
    void hidesAKeyWithoutAnEndLine() throws Exception {
        String sha =
                capture(
                        dataModule(
                                "-----BEGIN RSA PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\n\n"
                                        + FIRST
                                        + "\n"
                                        + SECOND
                                        + "\nCWx9==",
                                "crimson-one-visible"));
        String text = shown(sha);
        assertFalse(text.contains("CWFIRSTNL"));
        assertFalse(text.contains("CWSECONDNL"));
        assertFalse(text.contains("CWx9"));
        assertTrue(text.contains("crimson-one-visible"));
    }

    @Test
    void hidesASecretInASectionName() throws Exception {
        String secret = "CWvalue2000abcdefgh";
        byte[] name = ("x " + secret).getBytes(StandardCharsets.UTF_8);
        byte[] text = "crimson-section-text".getBytes(StandardCharsets.UTF_8);
        java.io.ByteArrayOutputStream out = new java.io.ByteArrayOutputStream();
        out.writeBytes(dataModule("password=" + secret));
        out.write(0);
        out.write(name.length + text.length + 1);
        out.write(name.length);
        out.writeBytes(name);
        out.writeBytes(text);
        String sha = capture(out.toByteArray());
        assertFalse(shown(sha).contains(secret));
    }

    @Test
    void masksALargeTextInShortTime() {
        Masker masker = new Masker(List.of(), null);
        String wat = "    i32.const 1\n".repeat(1_000_000);
        String result =
                Assertions.assertTimeoutPreemptively(
                        Duration.ofSeconds(6), () -> masker.mask(wat));
        assertEquals(wat, result);
    }

    private static Location location(String url, int historyId) {
        return new Location(url, "GET", 200, "", "", historyId, "test", historyId, historyId, 1);
    }

    @Test
    void aNewHostIsRecordedAfterTheLocationLimit() {
        Inventory inventory = new Inventory();
        ModuleEntry entry = new ModuleEntry("c".repeat(64));
        for (int i = 1; i <= 2_000; i++) {
            inventory.addLocation(entry, location("https://crimsonwall.com/a.wasm?v=" + i, i));
        }
        String other = "https://cdn.crimsonwall.com/a.wasm";
        assertEquals(
                Inventory.Added.NEW_LOCATION,
                inventory.addLocation(entry, location(other, 2_001)));
        assertEquals(entry.id(), inventory.moduleIdForUrl(other));
        // A new query of a known path is recorded and gets no new alert.
        String again = "https://crimsonwall.com/a.wasm?v=CW-new";
        assertEquals(
                Inventory.Added.CAPPED, inventory.addLocation(entry, location(again, 2_002)));
        assertEquals(entry.id(), inventory.moduleIdForUrl(again));
        ModuleEntry stored = inventory.get(entry.id());
        assertEquals(2_000, stored.locations().size());
        assertTrue(stored.locations().stream().anyMatch(l -> l.url().equals(other)));
        // No hit goes to a different URL.
        assertTrue(stored.locations().stream().allMatch(l -> l.hits() == 1));
    }
}
