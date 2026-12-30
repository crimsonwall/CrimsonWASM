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

import com.crimsonwall.crimsonwasm.store.Location;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.List;
import java.util.function.Consumer;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;

/** Where ZAP saw the module, with links to History and the Sites tree. */
@SuppressWarnings("serial")
final class LocationsTab extends DetailTab {

    private static final DateTimeFormatter TIME =
            DateTimeFormatter.ofPattern("yyyy-MM-dd HH:mm:ss").withZone(ZoneId.systemDefault());

    private final RowsModel model =
            new RowsModel(
                    Ui.columns(
                            "url", "method", "status", "type", "referer", "history", "source",
                            "first", "last", "hits"),
                    null);
    private final JTable table;
    private List<Location> locations = List.of();

    LocationsTab(WasmPanel owner) {
        super(owner);
        table =
                Ui.table(
                        model,
                        c -> c == 0 ? WasmTheme.Role.STRING : WasmTheme.Role.PUNCTUATION,
                        owner::theme);
        table.getColumnModel().getColumn(0).setPreferredWidth(400);
        Ui.onDoubleClick(table, row -> owner.showInHistory(locations.get(row)));
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        bar.add(Ui.button("locations.history", e -> selected(owner::showInHistory)));
        bar.add(Ui.button("locations.sites", e -> selected(owner::showInSites)));
        bar.add(Ui.button("locations.copy", e -> selected(l -> Ui.copy(l.url()))));
        bar.add(Ui.button("toolbar.refetch", e -> selected(owner::refetch)));
        add(bar, BorderLayout.NORTH);
        add(new JScrollPane(table), BorderLayout.CENTER);
    }

    private void selected(Consumer<Location> action) {
        int row = Ui.selectedRow(table);
        if (row >= 0) {
            action.accept(locations.get(row));
        }
    }

    /** Returns the selected location, or the first one, or null. */
    Location current() {
        int row = Ui.selectedRow(table);
        if (row >= 0) {
            return locations.get(row);
        }
        return locations.isEmpty() ? null : locations.get(0);
    }

    @Override
    void show(ModuleView view) {
        locations = view == null ? List.of() : view.entry().locations();
        List<Location> list = locations;
        model.set(
                list.size(),
                (r, c) -> {
                    Location l = list.get(r);
                    return switch (c) {
                        case 0 -> l.url();
                        case 1 -> l.method();
                        case 2 -> l.status();
                        case 3 -> l.contentType();
                        case 4 -> l.referer();
                        case 5 -> l.historyId() > 0 ? l.historyId() : "";
                        case 6 -> l.source();
                        case 7 -> TIME.format(Instant.ofEpochMilli(l.firstTime()));
                        case 8 -> TIME.format(Instant.ofEpochMilli(l.lastTime()));
                        default -> l.hits();
                    };
                });
    }
}
