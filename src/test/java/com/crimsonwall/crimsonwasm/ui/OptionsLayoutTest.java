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

import com.crimsonwall.crimsonwasm.ExtensionCrimsonWasm;
import com.crimsonwall.crimsonwasm.WasmCore;
import com.crimsonwall.crimsonwasm.capture.CaptureJob;
import com.crimsonwall.crimsonwasm.capture.Effects;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.store.Inventory;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.ResourceBundle;
import javax.swing.SwingUtilities;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.Constant;
import org.zaproxy.zap.utils.I18N;

/** Each options page must fit the ZAP options window and must show no HTML as text. */
class OptionsLayoutTest {

    @TempDir static Path home;

    @Test
    void optionsPagesFitTheWindow() throws Exception {
        Constant.setZapHome(home.toString());
        // Load the model first. It replaces the messages.
        org.parosproxy.paros.model.Model.getSingleton();
        Constant.messages = new I18N(Locale.ENGLISH);
        Constant.messages.addMessageBundle(
                "crimsonwasm",
                ResourceBundle.getBundle(
                        "com.crimsonwall.crimsonwasm.resources.Messages", Locale.ENGLISH));
        List<String> problems = new ArrayList<>();
        Throwable[] failure = new Throwable[1];
        SwingUtilities.invokeAndWait(
                () -> {
                    try {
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
                            var panel = new OptionsWasmPanel(extension);
                            panel.initParam(null);
                            problems.addAll(LayoutCheck.problems(panel, "wasm"));
                        } finally {
                            core.shutdown();
                        }
                    } catch (Exception e) {
                        failure[0] = e;
                    }
                });
        if (failure[0] != null) {
            throw new AssertionError(failure[0]);
        }
        assertEquals("", String.join("\n", problems));
    }

    private static void set(Object target, String name, Object value) throws Exception {
        java.lang.reflect.Field field = target.getClass().getDeclaredField(name);
        field.setAccessible(true);
        field.set(target, value);
    }
}
