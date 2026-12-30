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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.Limits;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.model.WasmExport;
import com.crimsonwall.crimsonwasm.model.WasmImport;
import com.crimsonwall.crimsonwasm.model.WasmSection;
import com.crimsonwall.crimsonwasm.store.StringCategory;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.util.List;
import org.junit.jupiter.api.Test;

class UiLogicTest {

    @Test
    void findsTextAndHex() {
        byte[] data = "crimson CW-value crimson".getBytes();
        assertEquals(8, HexSupport.find(data, HexSupport.needle("CW-"), 0));
        assertEquals(8, HexSupport.find(data, HexSupport.needle("43 57"), 20));
        assertEquals(-1, HexSupport.find(data, HexSupport.needle("missing"), 0));
        assertArrayEquals(new byte[] {0, 0x61}, HexSupport.needle("hex:0061"));
        assertEquals(255, HexSupport.parseOffset("0xff"));
        assertEquals(-1, HexSupport.parseOffset("crimson"));
    }

    @Test
    void paintsALargeModuleQuickly() {
        HexView view = new HexView();
        view.setData(new byte[24 * 1024 * 1024], List.of(new WasmSection("code", 10, 8, 1000)));
        view.setSize(view.getPreferredSize());
        BufferedImage image = new BufferedImage(700, 600, BufferedImage.TYPE_INT_RGB);
        long start = System.nanoTime();
        for (int i = 0; i < 20; i++) {
            Graphics2D g = image.createGraphics();
            g.translate(0, -i * 100_000);
            g.setClip(0, i * 100_000, 700, 600);
            view.paint(g);
            g.dispose();
        }
        assertTrue(System.nanoTime() - start < 5_000_000_000L);
    }

    @Test
    void listsFunctionsAndFollowsCalls() {
        AnalysisResult result =
                new AnalysisResult(
                        "0".repeat(64), 1, ModuleKind.WASM, 1, false, List.of(), List.of(),
                        List.of(new WasmImport("env", "crimson_log", "func", "(i32)")),
                        List.of(new WasmExport("crimson_main", "func", "()", 2)), 2,
                        new Limits(0, -1), new Limits(0, -1), -1, List.of(), "", "", List.of(),
                        List.of(), List.of(), null);
        List<FunctionIndex.Row> rows = FunctionIndex.rows(result);
        assertEquals(3, rows.size());
        assertEquals("func_1", rows.get(1).name());
        assertEquals("crimson_main", rows.get(2).name());
        assertEquals(2, FunctionIndex.callTarget("  call $crimson_main", rows));
        assertEquals(1, FunctionIndex.callTarget("  call 1", rows));
        assertEquals(0x1a2, FunctionIndex.offset("0x0001a2: call 1"));
        assertEquals(-1, FunctionIndex.offset("  i32.const 5"));
    }

    @Test
    void sortsStringsIntoCategories() {
        assertTrue(StringCategory.URL.matches("see https://crimsonwall.com/x"));
        assertTrue(StringCategory.IP_ADDRESS.matches("10.1.2.3"));
        assertTrue(StringCategory.FILE_PATH.matches("/home/crimson/src/lib.rs"));
        assertTrue(StringCategory.SQL.matches("SELECT name FROM crimson"));
        assertTrue(StringCategory.API_ROUTE.matches("/api/crimson"));
    }

    @Test
    void appliesThemeToNestedComponents() {
        javax.swing.JPanel panel = new javax.swing.JPanel();
        javax.swing.JTextField field = new javax.swing.JTextField();
        panel.add(field);
        WasmTheme.LIGHT.apply(panel);
        assertEquals(WasmTheme.LIGHT.field, field.getBackground());
        assertEquals(WasmTheme.LIGHT.background, panel.getBackground());
    }
}
