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

import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.store.Exporter;
import java.awt.BorderLayout;
import java.util.List;
import javax.swing.JScrollPane;
import javax.swing.JTable;

/** The findings of a module. A double click shows the bytes. */
@SuppressWarnings("serial")
final class FindingsTab extends DetailTab {

    private final RowsModel model =
            new RowsModel(
                    Ui.columns("severity", "category", "title", "evidence", "offset", "detail"),
                    null);
    private List<Finding> findings = List.of();

    FindingsTab(WasmPanel owner) {
        super(owner);
        JTable table =
                Ui.table(
                        model,
                        c ->
                                c == 3
                                        ? WasmTheme.Role.LINK
                                        : c == 4 ? WasmTheme.Role.NUMBER : WasmTheme.Role.PUNCTUATION,
                        owner::theme);
        Ui.onDoubleClick(
                table,
                row -> owner.showHex(findings.get(row).offset(), findings.get(row).length()));
        add(new JScrollPane(table), BorderLayout.CENTER);
    }

    @Override
    void show(ModuleView view) {
        if (view == null) {
            findings = List.of();
            model.clear();
            return;
        }
        findings = view.entry().findings();
        model.set(
                findings.size(),
                (r, c) -> {
                    Finding f = findings.get(r);
                    return switch (c) {
                        case 0 -> f.severity().name();
                        case 1 -> f.category().name();
                        case 2 -> f.title();
                        case 3 ->
                                Exporter.evidence(f, view.masker(), view.data(), view.reveal());
                        case 4 -> f.offset() < 0 ? "" : "0x" + Long.toHexString(f.offset());
                        default -> view.shown(f.detail());
                    };
                });
    }
}
