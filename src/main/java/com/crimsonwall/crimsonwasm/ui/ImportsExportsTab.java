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

import com.crimsonwall.crimsonwasm.model.WasmExport;
import com.crimsonwall.crimsonwasm.model.WasmImport;
import java.awt.BorderLayout;
import java.util.List;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;

/** Imports show the use of JavaScript. Exports are the entry points. */
@SuppressWarnings("serial")
final class ImportsExportsTab extends DetailTab {

    private final RowsModel imports =
            new RowsModel(Ui.columns("module", "name", "kind", "signature"), null);
    private final RowsModel exports =
            new RowsModel(Ui.columns("name", "kind", "signature", "index"), null);

    ImportsExportsTab(WasmPanel owner) {
        super(owner);
        JSplitPane split =
                new JSplitPane(
                        JSplitPane.VERTICAL_SPLIT,
                        new JScrollPane(
                                Ui.table(imports, c -> WasmTheme.Role.PUNCTUATION, owner::theme)),
                        new JScrollPane(
                                Ui.table(exports, c -> WasmTheme.Role.STRING, owner::theme)));
        split.setResizeWeight(0.5);
        add(split, BorderLayout.CENTER);
    }

    @Override
    void show(ModuleView view) {
        if (view == null || view.result() == null) {
            imports.clear();
            exports.clear();
            return;
        }
        List<WasmImport> in = view.result().imports();
        imports.set(
                in.size(),
                (r, c) -> {
                    WasmImport i = in.get(r);
                    return switch (c) {
                        case 0 -> view.shown(i.module());
                        case 1 -> view.shown(i.name());
                        case 2 -> i.kind();
                        default -> i.signature();
                    };
                });
        List<WasmExport> out = view.result().exports();
        exports.set(
                out.size(),
                (r, c) -> {
                    WasmExport x = out.get(r);
                    return switch (c) {
                        case 0 -> view.shown(x.name());
                        case 1 -> x.kind();
                        case 2 -> x.signature();
                        default -> String.valueOf(x.index());
                    };
                });
    }
}
