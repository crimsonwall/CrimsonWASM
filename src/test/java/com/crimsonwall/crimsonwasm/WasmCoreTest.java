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

import static com.crimsonwall.crimsonwasm.Fixtures.message;
import static com.crimsonwall.crimsonwasm.Fixtures.wasm;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.capture.CaptureJob;
import com.crimsonwall.crimsonwasm.capture.Effects;
import com.crimsonwall.crimsonwasm.capture.Intake;
import com.crimsonwall.crimsonwasm.engine.WasmEngine;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.store.Inventory;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import com.crimsonwall.crimsonwasm.store.ModuleState;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class WasmCoreTest {

    private static final String URL = "https://crimsonwall.com/crimson-app.wasm";

    @TempDir Path home;

    private final List<String> events = new ArrayList<>();
    private WasmCore core;

    @BeforeEach
    void setUp() {
        core =
                new WasmCore(
                        home,
                        new Effects() {
                            @Override
                            public synchronized void located(
                                    ModuleEntry e, Location l, CaptureJob j, Inventory.Added a) {
                                events.add(a.name());
                            }

                            @Override
                            public synchronized void analysed(
                                    ModuleEntry e, AnalysisResult r, byte[] d, CaptureJob j) {
                                events.add("ANALYSED");
                            }
                        },
                        id -> null);
    }

    @AfterEach
    void tearDown() {
        core.shutdown();
    }

    private void capture(String url, int status, byte[] body, int historyId) throws Exception {
        core.offer(
                Intake.probe(
                        message(url, status, body), historyId, "test", core::knowsUrl));
        assertTrue(core.worker().awaitIdle(10_000));
    }

    @Test
    void storesOneModuleAndRemovesDuplicates() throws Exception {
        byte[] data = wasm("crimson-one");
        capture(URL, 200, data, 1);
        capture(URL, 200, data, 1);
        capture(URL, 200, data, 2);
        String sha = WasmEngine.sha256(data);
        assertEquals(1, core.inventory().size());
        assertEquals(2, core.inventory().get(sha).locations().size());
        assertArrayEquals(data, core.bytes(sha));
        assertEquals(List.of("NEW_MODULE", "ANALYSED", "NEW_LOCATION"), events);
        assertEquals(sha, core.listModules().get(0).get("sha256"));
        assertEquals(1, core.getModule(sha).get("apiVersion"));
    }

    @Test
    void countsRepeatedSightingsWithoutHistory() throws Exception {
        byte[] data = wasm("crimson-nohistory");
        capture(URL, 200, data, 0);
        capture(URL, 200, data, 0);
        assertEquals(2, core.inventory().modules().get(0).hitCount());
    }

    @Test
    void records304AndReplacesThePlaceholder() throws Exception {
        capture(URL, 304, new byte[0], 1);
        assertEquals(ModuleState.NOT_CAPTURED, core.inventory().modules().get(0).state());
        byte[] data = wasm("crimson-later");
        capture(URL, 200, data, 2);
        assertEquals(1, core.inventory().size());
        capture(URL, 304, new byte[0], 3);
        assertEquals(2, core.inventory().get(WasmEngine.sha256(data)).locations().size());
    }

    @Test
    void marksLargeModules() throws Exception {
        core.settings().setMaxModuleMb(1);
        capture(URL, 200, wasm("a".repeat(2 * 1024 * 1024)), 1);
        assertEquals(ModuleState.TOO_LARGE, core.inventory().modules().get(0).state());
    }

    @Test
    void marksDroppedJobsAsNotAnalysed() throws Exception {
        CaptureJob job = Intake.probe(message(URL, 200, wasm("x")), 1, "test", u -> false);
        core.offer(job.withoutBody());
        assertTrue(core.worker().awaitIdle(10_000));
        assertEquals(ModuleState.NOT_ANALYSED, core.inventory().modules().get(0).state());
    }

    @Test
    void acceptsSubmittedModulesOnly() throws Exception {
        assertNull(core.submit("crimson text".getBytes(), URL));
        assertNotNull(core.submit(wasm("crimson-submit"), URL));
        assertTrue(core.worker().awaitIdle(10_000));
        assertEquals(1, core.inventory().size());
    }

    @Test
    void sessionChangeDropsMemory() throws Exception {
        capture(URL, 200, wasm("crimson-session"), 1);
        core.sessionClosing();
        assertEquals(0, core.inventory().size());
    }

    @Test
    void theVulnerabilityLookupIsOffByDefault(@org.junit.jupiter.api.io.TempDir java.nio.file.Path dir) {
        WasmSettings settings = new WasmSettings(dir);
        org.junit.jupiter.api.Assertions.assertFalse(settings.osvEnabled());
        settings.setOsvEnabled(true);
        org.junit.jupiter.api.Assertions.assertTrue(settings.osvEnabled());
    }
}
