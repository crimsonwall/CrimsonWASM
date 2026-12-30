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
import java.awt.Component;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionListener;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.function.Function;
import java.util.function.IntConsumer;
import javax.swing.JButton;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.table.DefaultTableCellRenderer;

/** Small helpers for the panels. */
final class Ui {

    private Ui() {}

    static JButton button(String key, ActionListener action) {
        JButton button = new JButton(Msg.get(key));
        button.addActionListener(action);
        return button;
    }

    static String[] columns(String... keys) {
        String[] names = new String[keys.length];
        for (int i = 0; i < keys.length; i++) {
            names[i] = Msg.get("column." + keys[i]);
        }
        return names;
    }

    /**
     * Builds a table with theme colours.
     *
     * @param model the model
     * @param role returns the colour role of a model column
     * @param theme returns the current theme
     */
    @SuppressWarnings("serial")
    static JTable table(
            RowsModel model,
            Function<Integer, WasmTheme.Role> role,
            java.util.function.Supplier<WasmTheme> theme) {
        JTable table = new JTable(model);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setAutoCreateRowSorter(true);
        table.setFillsViewportHeight(true);
        DefaultTableCellRenderer renderer =
                new DefaultTableCellRenderer() {
                    @Override
                    public Component getTableCellRendererComponent(
                            JTable t, Object v, boolean selected, boolean focus, int r, int c) {
                        super.getTableCellRendererComponent(t, v, selected, focus, r, c);
                        // Module data must show as text, never as HTML.
                        putClientProperty("html.disable", Boolean.TRUE);
                        setText(v == null ? "" : String.valueOf(v));
                        WasmTheme th = theme.get();
                        if (!selected) {
                            setBackground(th.background);
                            String text = String.valueOf(v);
                            setForeground(
                                    text.matches("HIGH|MEDIUM|LOW|INFO")
                                            ? th.risk(text)
                                            : th.color(role.apply(t.convertColumnIndexToModel(c))));
                        }
                        return this;
                    }
                };
        table.setDefaultRenderer(Object.class, renderer);
        table.setDefaultRenderer(Number.class, renderer);
        table.setDefaultRenderer(Long.class, renderer);
        table.setDefaultRenderer(Integer.class, renderer);
        return table;
    }

    /** Calls the action with the model row after a double click. */
    static void onDoubleClick(JTable table, IntConsumer action) {
        table.addMouseListener(
                new MouseAdapter() {
                    @Override
                    public void mouseClicked(MouseEvent e) {
                        int row = table.rowAtPoint(e.getPoint());
                        if (e.getClickCount() == 2 && row >= 0) {
                            action.accept(table.convertRowIndexToModel(row));
                        }
                    }
                });
    }

    /** Returns the selected model row, or -1. */
    static int selectedRow(JTable table) {
        int row = table.getSelectedRow();
        return row < 0 ? -1 : table.convertRowIndexToModel(row);
    }

    static void copy(String text) {
        Toolkit.getDefaultToolkit()
                .getSystemClipboard()
                .setContents(new StringSelection(text), null);
    }
}
