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
package com.crimsonwall.crimsonwasm.ui;

import static com.crimsonwall.crimsonwasm.Fixtures.wasm;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.ExtensionCrimsonWasm;
import com.crimsonwall.crimsonwasm.Fixtures;
import com.crimsonwall.crimsonwasm.WasmCore;
import com.crimsonwall.crimsonwasm.capture.CaptureJob;
import com.crimsonwall.crimsonwasm.capture.Effects;
import com.crimsonwall.crimsonwasm.capture.HistoryScanner;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.DotNetInfo;
import com.crimsonwall.crimsonwasm.model.WasmString;
import com.crimsonwall.crimsonwasm.store.Inventory;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.Masker;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.lang.reflect.Field;
import java.nio.file.Path;
import java.util.List;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Builds the panels without a screen and fills each tab with data. */
class UiSmokeTest {

    @TempDir Path home;

    private static void set(Object target, String name, Object value) throws Exception {
        Field field = ExtensionCrimsonWasm.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    @Test
    void buildsAndFillsTheTabs() throws Exception {
        WasmCore core =
                new WasmCore(
                        home,
                        new Effects() {
                            @Override
                            public void located(
                                    ModuleEntry e, Location l, CaptureJob j, Inventory.Added a) {}

                            @Override
                            public void analysed(
                                    ModuleEntry e, AnalysisResult r, byte[] d, CaptureJob j) {}
                        },
                        id -> null);
        try {
            ExtensionCrimsonWasm extension = new ExtensionCrimsonWasm();
            set(extension, "core", core);
            set(extension, "historyScanner", new HistoryScanner(core));
            byte[] data = wasm("key=" + Fixtures.SECRET);
            String sha = core.submit(data, "https://crimsonwall.com/crimson.wasm");
            assertTrue(core.worker().awaitIdle(10_000));
            ModuleEntry entry = core.inventory().get(sha);
            entry.setFindings(List.of(Fixtures.secret(12, Fixtures.SECRET.length())));
            AnalysisResult result =
                    Fixtures.result(
                            data,
                            List.of(new WasmString("key=" + Fixtures.SECRET, 8, "data", "ascii")),
                            entry.findings());
            ModuleView view =
                    new ModuleView(
                            entry,
                            result,
                            data,
                            new Masker(entry.findings(), data),
                            false,
                            List.of(entry),
                            result);

            SwingUtilities.invokeAndWait(
                    () -> {
                        WasmPanel panel = new WasmPanel(extension);
                        for (DetailTab tab :
                                List.of(
                                        new OverviewTab(panel),
                                        new FindingsTab(panel),
                                        new StringsTab(panel),
                                        new ImportsExportsTab(panel),
                                        new FunctionsTab(panel),
                                        new DotNetTab(panel),
                                        new SectionsTab(panel),
                                        new HexTab(panel),
                                        new LocationsTab(panel))) {
                            tab.show(view);
                            tab.show(null);
                        }
                        panel.open(sha, "");
                        // Build the menus too. They open no window here.
                        assertTrue(panel.exportMenu().getComponentCount() > 0);
                        new PopupMenuOpenInWasm(extension);
                        new OptionsWasmPanel(extension).initParam(null);
                        panel.cleanup();
                    });
            assertTrue(!OverviewTab.describe(view).contains(Fixtures.SECRET));

            AnalysisResult dotNet =
                    new AnalysisResult(
                            result.sha256(), 1, result.kind(), 1, false, List.of(), List.of(),
                            List.of(), List.of(), 0, result.memory(), result.table(), -1,
                            List.of(), "", "", List.of(), List.of(), List.of(),
                            new DotNetInfo(
                                    true, -1, "crimson", "1.0", "", ".NET 8",
                                    List.of("System.Runtime"), List.of(Fixtures.SECRET)));
            SwingUtilities.invokeAndWait(
                    () -> {
                        WasmPanel panel = new WasmPanel(extension);
                        new DotNetTab(panel)
                                .show(
                                        new ModuleView(
                                                entry, dotNet, data, view.masker(), false,
                                                List.of(), null));
                        panel.cleanup();
                    });
        } finally {
            core.shutdown();
        }
    }
}
