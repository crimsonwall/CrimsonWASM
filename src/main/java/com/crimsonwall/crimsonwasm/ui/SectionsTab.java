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

import com.crimsonwall.crimsonwasm.model.WasmSection;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.List;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;

/** The section list. A double click shows the section in the hex view. */
@SuppressWarnings("serial")
final class SectionsTab extends DetailTab {

    private final RowsModel model =
            new RowsModel(
                    Ui.columns("id", "name", "offset", "size"),
                    new Class<?>[] {Integer.class, String.class, String.class, Long.class});
    private final JTable table;
    private List<WasmSection> sections = List.of();

    SectionsTab(WasmPanel owner) {
        super(owner);
        table =
                Ui.table(
                        model,
                        c -> c == 1 ? WasmTheme.Role.KEY : WasmTheme.Role.NUMBER,
                        owner::theme);
        Ui.onDoubleClick(
                table,
                row ->
                        owner.showHex(
                                sections.get(row).offset(),
                                (int) Math.min(Integer.MAX_VALUE, sections.get(row).size())));
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        bar.add(
                Ui.button(
                        "sections.export",
                        e -> {
                            int row = Ui.selectedRow(table);
                            if (row >= 0) {
                                owner.exportSection(sections.get(row));
                            }
                        }));
        add(bar, BorderLayout.NORTH);
        add(new JScrollPane(table), BorderLayout.CENTER);
    }

    @Override
    void show(ModuleView view) {
        sections = view == null || view.result() == null ? List.of() : view.result().sections();
        List<WasmSection> list = sections;
        model.set(
                list.size(),
                (r, c) -> {
                    WasmSection s = list.get(r);
                    return switch (c) {
                        case 0 -> s.id();
                        case 1 -> view.shown(s.name());
                        case 2 -> String.format("0x%08x", s.offset());
                        default -> s.size();
                    };
                });
    }
}
