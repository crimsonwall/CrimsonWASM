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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTimeout;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.ExtensionCrimsonWasm;
import com.crimsonwall.crimsonwasm.Fixtures;
import com.crimsonwall.crimsonwasm.WasmCore;
import com.crimsonwall.crimsonwasm.capture.CaptureJob;
import com.crimsonwall.crimsonwasm.capture.Effects;
import com.crimsonwall.crimsonwasm.capture.HistoryScanner;
import com.crimsonwall.crimsonwasm.engine.WasmEngine;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.WasmString;
import com.crimsonwall.crimsonwasm.store.Inventory;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.Masker;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.awt.Container;
import java.io.ByteArrayOutputStream;
import java.io.StringWriter;
import java.lang.reflect.Field;
import java.nio.file.Path;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JList;
import javax.swing.ListCellRenderer;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Tests for the review findings of the work panel. */
class ReviewRegressionUiTest {

    @TempDir Path home;

    private WasmCore core() {
        return new WasmCore(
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
    }

    private static void set(Object target, String name, Object value) throws Exception {
        Field field = ExtensionCrimsonWasm.class.getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }

    private static void combos(Container parent, List<JComboBox<?>> out) {
        for (java.awt.Component c : parent.getComponents()) {
            if (c instanceof JComboBox<?> combo) {
                out.add(combo);
            } else if (c instanceof Container container) {
                combos(container, out);
            }
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void sectionNamesNeverShowAsHtml() throws Exception {
        WasmCore core = core();
        try {
            ExtensionCrimsonWasm extension = new ExtensionCrimsonWasm();
            set(extension, "core", core);
            set(extension, "historyScanner", new HistoryScanner(core));
            SwingUtilities.invokeAndWait(
                    () -> {
                        WasmPanel panel = new WasmPanel(extension);
                        List<JComboBox<?>> found = new ArrayList<>();
                        combos(new StringsTab(panel), found);
                        String name = "<html><img src='http://crimsonwall.com/CW-x.png'>";
                        JComboBox<String> section = (JComboBox<String>) found.get(0);
                        JComponent shown =
                                (JComponent)
                                        ((ListCellRenderer<String>) section.getRenderer())
                                                .getListCellRendererComponent(
                                                        new JList<>(), name, 0, false, false);
                        // Swing stores an HTML view under this key.
                        assertNull(shown.getClientProperty("html"));
                        panel.cleanup();
                    });
        } finally {
            core.shutdown();
        }
    }

    @Test
    void theTableReadsEachValueOneTime() {
        AtomicInteger reads = new AtomicInteger();
        RowsModel model = new RowsModel(new String[] {"a"}, null);
        model.set(3, (r, c) -> "CW-" + reads.incrementAndGet());
        for (int i = 0; i < 10; i++) {
            model.getValueAt(1, 0);
        }
        assertEquals(1, reads.get());
    }

    @Test
    void theFilterReturnsTheMaskedTextForEachRow() {
        byte[] data = Fixtures.wasm("password=CWpasswordvalue000001");
        WasmString string =
                new WasmString("password=CWpasswordvalue000001", 8, "data", "ascii");
        ModuleEntry entry = new ModuleEntry("a".repeat(64));
        ModuleView view =
                new ModuleView(
                        entry,
                        Fixtures.result(data, List.of(string), List.of()),
                        data,
                        new Masker(List.of(), data),
                        false,
                        List.of(),
                        null);
        List<StringsTab.Shown> rows = StringsTab.filter(view, "", null, null, null);
        assertFalse(rows.get(0).value().contains("CWpasswordvalue"));
    }

    @Test
    void exportsAllFunctionsFromOneParse() {
        int count = 100_000;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(new byte[] {0, 'a', 's', 'm', 1, 0, 0, 0});
        // One type, then many empty functions.
        out.writeBytes(new byte[] {1, 4, 1, 0x60, 0, 0});
        section(out, 3, count, new byte[] {0});
        section(out, 10, count, new byte[] {2, 0, 0x0B});
        byte[] data = out.toByteArray();
        WasmEngine engine = new WasmEngine();
        List<FunctionIndex.Row> rows =
                FunctionIndex.rows(
                        engine.analyze(
                                data, com.crimsonwall.crimsonwasm.engine.AnalysisOptions.defaults()));
        assertEquals(count, rows.size());
        StringWriter text = new StringWriter();
        assertTimeout(
                Duration.ofSeconds(30),
                () ->
                        WasmPanel.writeWat(
                                text,
                                engine.functionPrinter(data),
                                rows,
                                -1,
                                s -> s,
                                () -> false));
        assertTrue(text.toString().contains("(;99999;)"));
    }

    @Test
    void cutsALargeFunctionView() {
        String shown = FunctionsTab.forDisplay("x".repeat(3_000_000));
        assertTrue(shown.length() < 3_000);
        assertTrue(
                FunctionsTab.forDisplay("CW\n".repeat(1_000_000)).length()
                        < FunctionsTab.MAX_SHOWN + 200);
    }

    /** Writes a section with many equal items. */
    private static void section(ByteArrayOutputStream out, int id, int count, byte[] item) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        number(body, count);
        for (int i = 0; i < count; i++) {
            body.writeBytes(item);
        }
        out.write(id);
        number(out, body.size());
        out.writeBytes(body.toByteArray());
    }

    private static void number(ByteArrayOutputStream out, long value) {
        long v = value;
        do {
            int part = (int) (v & 0x7F);
            v >>>= 7;
            out.write(v != 0 ? part | 0x80 : part);
        } while (v != 0);
    }
}
