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
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.List;
import java.util.function.UnaryOperator;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.JTextPane;
import javax.swing.SwingUtilities;
import javax.swing.text.BadLocationException;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;

/**
 * The function list and the WAT text of the selected function. A double click on a call opens that
 * function. A double click on an offset shows the bytes.
 */
@SuppressWarnings("serial")
final class FunctionsTab extends DetailTab {

    private static final int MAX_COLOURED = 200_000;
    /** The largest text in the view. A larger text blocks the Swing thread. */
    static final int MAX_SHOWN = 500_000;

    /** The longest line in the view. */
    private static final int MAX_LINE = 2_000;

    private static final Pattern TOKEN =
            Pattern.compile(
                    "(?<comment>;;[^\\n]*|\\(;[^\\n]*?;\\))"
                            + "|(?<string>\"(?:[^\"\\\\\\n]|\\\\.){0,2000}\")"
                            + "|(?<key>\\b(?:func|block|loop|if|else|end|param|result|local)\\b)"
                            + "|(?<link>\\b(?:return_)?call\\s+\\S+)"
                            + "|(?<name>\\$[^\\s()]+)"
                            + "|(?<type>\\b(?:i32|i64|f32|f64|v128|funcref|externref)\\b(?!\\.))"
                            + "|(?<number>(?<![\\w.])-?(?:0x[0-9a-fA-F]+|\\d+(?:\\.\\d+)?)\\b)");

    private final RowsModel model =
            new RowsModel(Ui.columns("index", "name", "signature", "kind"), null);
    private final JTable table;
    private final JTextField filter = new JTextField(14);
    private final JTextField find = new JTextField(14);
    private final JTextPane wat = new JTextPane();
    private final JLabel note = new JLabel();
    private ModuleView current;
    private List<FunctionIndex.Row> all = List.of();
    private List<FunctionIndex.Row> rows = List.of();
    private String text = "";
    private volatile int version;

    FunctionsTab(WasmPanel owner) {
        super(owner);
        table = Ui.table(model, c -> WasmTheme.Role.STRING, owner::theme);
        wat.setEditable(false);
        wat.setFont(new java.awt.Font(java.awt.Font.MONOSPACED, java.awt.Font.PLAIN, 12));

        JPanel left = new JPanel(new BorderLayout());
        left.add(filter, BorderLayout.NORTH);
        left.add(new JScrollPane(table), BorderLayout.CENTER);

        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        bar.add(new JLabel(Msg.get("functions.find")));
        bar.add(find);
        bar.add(Ui.button("functions.export", e -> owner.exportWat(selected())));
        bar.add(Ui.button("functions.exportAll", e -> owner.exportWat(-1)));
        bar.add(note);
        JPanel right = new JPanel(new BorderLayout());
        right.add(bar, BorderLayout.NORTH);
        right.add(new JScrollPane(wat), BorderLayout.CENTER);

        JSplitPane split = new JSplitPane(JSplitPane.HORIZONTAL_SPLIT, left, right);
        split.setResizeWeight(0.3);
        add(split, BorderLayout.CENTER);

        filter.addActionListener(e -> filterRows());
        find.addActionListener(e -> findNext());
        table.getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting()) {
                                load(selected());
                            }
                        });
        wat.addMouseListener(
                new MouseAdapter() {
                    @Override
                    public void mouseClicked(MouseEvent e) {
                        if (e.getClickCount() == 2) {
                            follow(wat.viewToModel2D(e.getPoint()));
                        }
                    }
                });
    }

    private int selected() {
        int row = Ui.selectedRow(table);
        return row < 0 || row >= rows.size() ? -1 : rows.get(row).index();
    }

    @Override
    void show(ModuleView view) {
        current = view;
        all =
                view == null || view.result() == null
                        ? List.of()
                        : FunctionIndex.rows(view.result());
        setText("");
        note.setText(
                view != null && view.entry().kind() == ModuleKind.DOTNET_WEBCIL
                        ? Msg.get("functions.webcil")
                        : "");
        filterRows();
    }

    private void filterRows() {
        String needle = filter.getText().toLowerCase(java.util.Locale.ROOT);
        rows =
                all.stream()
                        // Filter on the shown name, so the filter does not leak a masked secret.
                        .filter(
                                r ->
                                        needle.isEmpty()
                                                || current.shown(r.name())
                                                        .toLowerCase(java.util.Locale.ROOT)
                                                        .contains(needle))
                        .toList();
        List<FunctionIndex.Row> list = rows;
        ModuleView view = current;
        model.set(
                list.size(),
                (r, c) -> {
                    FunctionIndex.Row row = list.get(r);
                    return switch (c) {
                        case 0 -> row.index();
                        case 1 -> view.shown(row.name());
                        case 2 -> row.signature();
                        default -> Msg.get(row.imported() ? "functions.imported" : "functions.local");
                    };
                });
    }

    private void load(int index) {
        int job = ++version;
        ModuleView view = current;
        if (index < 0 || view == null || view.data() == null) {
            return;
        }
        setText(Msg.get("loading"));
        owner.background(
                () -> {
                    // A newer selection makes this job useless.
                    if (job != version) {
                        return;
                    }
                    String result =
                            forDisplay(
                                    owner.core().engine().functionWat(view.data(), index),
                                    view::shown);
                    SwingUtilities.invokeLater(
                            () -> {
                                if (job == version) {
                                    setText(result);
                                }
                            });
                });
    }

    private static final String NOT_COMPLETE =
            ";; The view is not complete. Use Export WAT for the full text.\n";

    /**
     * Masks and cuts the text for the view. It cuts at a line end before the mask step, so a long
     * function masks fast and no secret is cut into parts.
     */
    static String forDisplay(String wat, UnaryOperator<String> shown) {
        int newline = wat.indexOf('\n', Math.min(wat.length(), MAX_SHOWN));
        boolean cut = newline >= 0 && newline + 1 < wat.length();
        String result = forDisplay(shown.apply(cut ? wat.substring(0, newline + 1) : wat));
        return cut && !result.endsWith(NOT_COMPLETE) ? result + NOT_COMPLETE : result;
    }

    /** Cuts long lines and a long text. The export holds the full text. */
    static String forDisplay(String wat) {
        StringBuilder sb = new StringBuilder(Math.min(wat.length(), MAX_SHOWN) + 100);
        int start = 0;
        while (start < wat.length() && sb.length() < MAX_SHOWN) {
            int newline = wat.indexOf('\n', start);
            int end = newline < 0 ? wat.length() : newline;
            int shown = Math.min(end - start, Math.min(MAX_LINE, MAX_SHOWN - sb.length()));
            sb.append(wat, start, start + shown);
            if (shown < end - start) {
                sb.append(" ...");
            }
            sb.append('\n');
            start = end + 1;
        }
        if (start < wat.length()) {
            sb.append(NOT_COMPLETE);
        }
        return sb.toString();
    }

    private void setText(String value) {
        text = value.replace("\r", "");
        WasmTheme theme = owner.theme();
        wat.setText("");
        StyledDocument doc = wat.getStyledDocument();
        try {
            SimpleAttributeSet base = style(theme.color(WasmTheme.Role.PUNCTUATION));
            doc.insertString(0, text, base);
            if (text.length() <= MAX_COLOURED) {
                Matcher m = TOKEN.matcher(text);
                while (m.find()) {
                    doc.setCharacterAttributes(
                            m.start(), m.end() - m.start(), style(colour(m, theme)), true);
                }
            }
        } catch (BadLocationException e) {
            wat.setText(text);
        }
        wat.setCaretPosition(0);
    }

    private static java.awt.Color colour(Matcher m, WasmTheme theme) {
        if (m.group("comment") != null) {
            return theme.color(WasmTheme.Role.OFFSET);
        }
        if (m.group("string") != null || m.group("name") != null) {
            return theme.color(WasmTheme.Role.STRING);
        }
        if (m.group("key") != null) {
            return theme.color(WasmTheme.Role.KEY);
        }
        if (m.group("link") != null) {
            return theme.color(WasmTheme.Role.LINK);
        }
        if (m.group("type") != null) {
            return theme.color(WasmTheme.Role.TYPE);
        }
        return theme.color(WasmTheme.Role.NUMBER);
    }

    private static SimpleAttributeSet style(java.awt.Color colour) {
        SimpleAttributeSet set = new SimpleAttributeSet();
        StyleConstants.setForeground(set, colour);
        return set;
    }

    private void findNext() {
        String needle = find.getText().toLowerCase(java.util.Locale.ROOT);
        if (needle.isEmpty()) {
            return;
        }
        String haystack = text.toLowerCase(java.util.Locale.ROOT);
        int at = haystack.indexOf(needle, wat.getSelectionEnd());
        if (at < 0) {
            at = haystack.indexOf(needle);
        }
        if (at >= 0) {
            wat.requestFocusInWindow();
            wat.select(at, at + needle.length());
        }
    }

    private void follow(int position) {
        if (position < 0 || position > text.length()) {
            return;
        }
        int start = text.lastIndexOf('\n', Math.max(0, position - 1)) + 1;
        int end = text.indexOf('\n', position);
        String line = text.substring(start, end < 0 ? text.length() : end);
        int target = FunctionIndex.callTarget(line, all);
        if (target >= 0) {
            filter.setText("");
            filterRows();
            for (int i = 0; i < rows.size(); i++) {
                if (rows.get(i).index() == target) {
                    int view = table.convertRowIndexToView(i);
                    table.setRowSelectionInterval(view, view);
                    table.scrollRectToVisible(table.getCellRect(view, 0, true));
                }
            }
            return;
        }
        long offset = FunctionIndex.offset(line);
        if (offset >= 0) {
            owner.showHex(offset, 1);
        }
    }
}
