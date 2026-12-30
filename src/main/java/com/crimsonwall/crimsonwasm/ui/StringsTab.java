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
import com.crimsonwall.crimsonwasm.model.WasmString;
import com.crimsonwall.crimsonwasm.store.RegexDeadline;
import com.crimsonwall.crimsonwasm.store.StringCategory;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

/** The extracted strings with filters for text, regex, section and category. */
@SuppressWarnings("serial")
final class StringsTab extends DetailTab {

    private final RowsModel model =
            new RowsModel(Ui.columns("offset", "section", "encoding", "value"), null);
    private final JTextField filter = new JTextField(24);
    private final JCheckBox regex = new JCheckBox(Msg.get("strings.regex"));
    private final JComboBox<String> section = new JComboBox<>();
    private final JComboBox<String> category = new JComboBox<>();
    private final JLabel count = new JLabel();
    private ModuleView current;
    private List<WasmString> shown = List.of();
    private int version;
    private boolean updating;

    StringsTab(WasmPanel owner) {
        super(owner);
        category.addItem(Msg.get("filter.all"));
        for (StringCategory c : StringCategory.values()) {
            category.addItem(c.name());
        }
        category.addItem("SECRET");
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        bar.add(filter);
        bar.add(regex);
        bar.add(section);
        bar.add(category);
        bar.add(count);
        add(bar, BorderLayout.NORTH);
        filter.addActionListener(e -> apply());
        regex.addActionListener(e -> apply());
        section.addActionListener(e -> apply());
        category.addActionListener(e -> apply());

        JTable table =
                Ui.table(
                        model,
                        c -> c == 3 ? WasmTheme.Role.STRING : WasmTheme.Role.NUMBER,
                        owner::theme);
        table.getColumnModel().getColumn(3).setPreferredWidth(600);
        Ui.onDoubleClick(
                table,
                row -> {
                    WasmString s = shown.get(row);
                    int length =
                            "utf16le".equalsIgnoreCase(s.encoding())
                                    ? 2 * s.value().length()
                                    : s.value().getBytes(StandardCharsets.UTF_8).length;
                    owner.showHex(s.offset(), length);
                });
        add(new JScrollPane(table), BorderLayout.CENTER);
    }

    @Override
    void show(ModuleView view) {
        current = view;
        updating = true;
        section.removeAllItems();
        section.addItem(Msg.get("filter.all"));
        if (view != null && view.result() != null) {
            view.result().strings().stream()
                    .map(WasmString::section)
                    .distinct()
                    .forEach(section::addItem);
        }
        updating = false;
        apply();
    }

    private void apply() {
        if (updating) {
            return;
        }
        int job = ++version;
        ModuleView view = current;
        if (view == null || view.result() == null) {
            shown = List.of();
            model.clear();
            count.setText("");
            return;
        }
        String text = filter.getText();
        boolean useRegex = regex.isSelected();
        String sectionName =
                section.getSelectedIndex() > 0 ? (String) section.getSelectedItem() : null;
        String categoryName =
                category.getSelectedIndex() > 0 ? (String) category.getSelectedItem() : null;
        Pattern pattern;
        try {
            pattern =
                    useRegex && !text.isEmpty()
                            ? Pattern.compile(text, Pattern.CASE_INSENSITIVE)
                            : null;
        } catch (PatternSyntaxException e) {
            count.setText(Msg.get("strings.badregex"));
            return;
        }
        count.setText(Msg.get("loading"));
        owner.background(
                () -> {
                    List<WasmString> result = filter(view, text, pattern, sectionName, categoryName);
                    SwingUtilities.invokeLater(
                            () -> {
                                if (job == version) {
                                    display(view, result);
                                }
                            });
                });
    }

    static List<WasmString> filter(
            ModuleView view, String text, Pattern pattern, String section, String category) {
        String lower = text.toLowerCase(java.util.Locale.ROOT);
        List<WasmString> result = new ArrayList<>();
        long end = System.currentTimeMillis() + 20_000;
        for (WasmString s : view.result().strings()) {
            if (section != null && !section.equals(s.section())) {
                continue;
            }
            // Filter on the shown value, so the filter does not leak a masked secret.
            String value = view.reveal() ? s.value() : view.masker().mask(s);
            if (category != null) {
                if ("SECRET".equals(category)) {
                    if (view.masker().mask(s).equals(s.value())) {
                        continue;
                    }
                } else if (!StringCategory.valueOf(category).matches(s.value())) {
                    continue;
                }
            }
            if (pattern != null) {
                try {
                    if (!pattern.matcher(RegexDeadline.wrap(value, 200)).find()) {
                        continue;
                    }
                } catch (RegexDeadline.TimeoutException | StackOverflowError e) {
                    break;
                }
            } else if (!lower.isEmpty()
                    && !value.toLowerCase(java.util.Locale.ROOT).contains(lower)) {
                continue;
            }
            result.add(s);
            if (System.currentTimeMillis() > end) {
                break;
            }
        }
        return result;
    }

    private void display(ModuleView view, List<WasmString> result) {
        shown = result;
        count.setText(Msg.get("strings.count", result.size(), view.result().strings().size()));
        model.set(
                result.size(),
                (r, c) -> {
                    WasmString s = result.get(r);
                    return switch (c) {
                        case 0 -> String.format("0x%08x", s.offset());
                        case 1 -> s.section();
                        case 2 -> s.encoding();
                        default -> view.reveal() ? s.value() : view.masker().mask(s);
                    };
                });
    }
}
