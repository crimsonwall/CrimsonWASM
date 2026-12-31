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

import com.crimsonwall.crimsonwasm.Msg;
import com.crimsonwall.crimsonwasm.model.DotNetInfo;
import java.awt.BorderLayout;
import java.util.List;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTextArea;
import javax.swing.SwingUtilities;

/** The assembly, its references and its user strings. */
@SuppressWarnings("serial")
final class DotNetTab extends DetailTab {

    private final JTextArea info = new JTextArea(6, 20);
    private final RowsModel references = new RowsModel(Ui.columns("reference"), null);
    private final RowsModel strings = new RowsModel(Ui.columns("value"), null);

    private int version;

    DotNetTab(WasmPanel owner) {
        super(owner);
        info.setEditable(false);
        JSplitPane split =
                new JSplitPane(
                        JSplitPane.HORIZONTAL_SPLIT,
                        new JScrollPane(
                                Ui.table(references, c -> WasmTheme.Role.KEY, owner::theme)),
                        new JScrollPane(
                                Ui.table(strings, c -> WasmTheme.Role.STRING, owner::theme)));
        split.setResizeWeight(0.3);
        add(new JScrollPane(info), BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
    }

    @Override
    void show(ModuleView view) {
        int job = ++version;
        DotNetInfo d = view == null || view.result() == null ? null : view.result().dotNet();
        if (d == null) {
            info.setText("");
            references.clear();
            strings.clear();
            return;
        }
        info.setText(
                Msg.get(
                        "dotnet.info",
                        view.shown(d.assemblyName()),
                        view.shown(d.assemblyVersion()),
                        view.shown(d.culture()),
                        view.shown(d.targetFramework()),
                        d.webcilVersion() < 0 ? "-" : String.valueOf(d.webcilVersion()),
                        Msg.get(d.valid() ? "yes" : "no")));
        List<String> refs = d.references();
        references.set(refs.size(), (r, c) -> view.shown(refs.get(r)));
        List<String> user = d.userStrings();
        strings.clear();
        // There can be many user strings. Mask them in the background.
        owner.background(
                () -> {
                    List<String> safe = user.stream().map(view::shown).toList();
                    SwingUtilities.invokeLater(
                            () -> {
                                if (job == version) {
                                    strings.set(safe.size(), (r, c) -> safe.get(r));
                                }
                            });
                });
    }
}
