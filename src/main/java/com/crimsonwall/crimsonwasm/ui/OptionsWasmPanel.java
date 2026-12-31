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

import com.crimsonwall.crimsonwasm.ExtensionCrimsonWasm;
import com.crimsonwall.crimsonwasm.Msg;
import com.crimsonwall.crimsonwasm.WasmCore;
import com.crimsonwall.crimsonwasm.WasmSettings;
import com.crimsonwall.crimsonwasm.alert.AlertType;
import com.crimsonwall.crimsonwasm.model.Severity;
import com.crimsonwall.crimsonwasm.store.FileStore;
import com.crimsonwall.crimsonwasm.store.SecretRules;
import java.awt.BorderLayout;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.GridLayout;
import java.awt.Insets;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.EnumMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import javax.swing.DefaultCellEditor;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JOptionPane;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSpinner;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SpinnerNumberModel;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableCellRenderer;
import javax.swing.table.DefaultTableModel;
import org.parosproxy.paros.view.AbstractParamPanel;

/** The options: limits, strings, secret rules, alerts, storage and display. */
@SuppressWarnings("serial")
public class OptionsWasmPanel extends AbstractParamPanel {

    private final transient ExtensionCrimsonWasm extension;

    private final JSpinner maxModule = spinner(1, 1024);
    private final JSpinner queue = spinner(16, 4096);
    private final JSpinner seconds = spinner(1, 600);
    private final JSpinner minLength = spinner(3, 100);
    private final JSpinner maxStrings = spinner(100, 2_000_000);
    private final JSpinner storeLimit = spinner(16, 1_000_000);
    private final JSpinner derivedKb = spinner(1, 16_384);
    private final JCheckBox codeStrings = new JCheckBox(Msg.get("options.codeStrings"));
    private final JCheckBox derived = new JCheckBox(Msg.get("options.derived"));
    private final JCheckBox masking = new JCheckBox(Msg.get("options.masking"));
    private final JCheckBox dark = new JCheckBox(Msg.get("options.dark"));
    private final JCheckBox osv = new JCheckBox(Msg.get("options.osv"));
    private final JSpinner osvCache = spinner(1, 365);
    private final JTextField folder = new JTextField(20);
    private final Map<AlertType, JCheckBox> alerts = new EnumMap<>(AlertType.class);
    private final DefaultTableModel rules =
            new DefaultTableModel(Ui.columns("enabled", "name", "severity", "regex"), 0) {
                @Override
                public Class<?> getColumnClass(int column) {
                    return column == 0 ? Boolean.class : String.class;
                }
            };
    private final JTable ruleTable = new JTable(rules);
    private final JTextArea disabled = new JTextArea(4, 20);
    private final JTextArea enabled = new JTextArea(4, 20);
    private final JTextArea osvDeny = new JTextArea(4, 20);

    public OptionsWasmPanel(ExtensionCrimsonWasm extension) {
        this.extension = extension;
        setName("Crimson Wasm");
        setLayout(new BorderLayout());
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab(Msg.get("options.general"), scrollable(general()));
        tabs.addTab(Msg.get("options.rules"), rulesPanel());
        tabs.addTab(Msg.get("options.alerts"), scrollable(alertsPanel()));
        add(tabs, BorderLayout.CENTER);
    }

    private static JSpinner spinner(int min, int max) {
        return new JSpinner(new SpinnerNumberModel(min, min, max, 1));
    }

    private static void row(JPanel panel, int y, String key, java.awt.Component component) {
        GridBagConstraints c = new GridBagConstraints();
        c.gridy = y;
        c.anchor = GridBagConstraints.WEST;
        c.insets = new Insets(2, 4, 2, 4);
        if (key != null) {
            panel.add(new JLabel(Msg.get(key)), c);
            c.gridx = 1;
        } else {
            // A part without a label gets the full width. Long text then fits the window.
            c.gridx = 0;
            c.gridwidth = 2;
            if (component instanceof WrapText) {
                c.fill = GridBagConstraints.HORIZONTAL;
            }
        }
        c.weightx = 1;
        panel.add(component, c);
    }

    /** Puts a tab in a scroll pane. A small window then keeps all parts in reach. */
    private static JScrollPane scrollable(JPanel panel) {
        JScrollPane scroll = new JScrollPane(panel);
        scroll.setBorder(null);
        scroll.getVerticalScrollBar().setUnitIncrement(16);
        return scroll;
    }

    private JPanel general() {
        JPanel panel = new JPanel(new GridBagLayout());
        int y = 0;
        row(panel, y++, "options.maxModule", maxModule);
        row(panel, y++, "options.queue", queue);
        row(panel, y++, "options.seconds", seconds);
        row(panel, y++, "options.minLength", minLength);
        row(panel, y++, "options.maxStrings", maxStrings);
        row(panel, y++, null, codeStrings);
        row(panel, y++, null, derived);
        row(panel, y++, "options.derivedKb", derivedKb);
        row(panel, y++, "options.folder", folder);
        row(panel, y++, null, Ui.button("options.browse", e -> browse()));
        row(panel, y++, null, new WrapText(Msg.get("options.folderNote")));
        row(panel, y++, "options.storeLimit", storeLimit);
        row(panel, y++, null, masking);
        row(panel, y++, null, dark);
        row(panel, y++, null, osv);
        row(panel, y++, "options.osvcache", osvCache);
        // The label is long, so the list goes below it.
        row(panel, y++, null, new WrapText(Msg.get("options.osvDeny")));
        row(panel, y, null, new JScrollPane(osvDeny));
        return panel;
    }

    private void browse() {
        JFileChooser chooser = new JFileChooser(folder.getText());
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if (chooser.showOpenDialog(this) == JFileChooser.APPROVE_OPTION) {
            folder.setText(chooser.getSelectedFile().getAbsolutePath());
        }
    }

    private JPanel rulesPanel() {
        JComboBox<String> severity = new JComboBox<>();
        for (Severity s : Severity.values()) {
            severity.addItem(s.name());
        }
        ruleTable.getColumnModel().getColumn(2).setCellEditor(new DefaultCellEditor(severity));
        ruleTable.getColumnModel().getColumn(3).setPreferredWidth(300);
        ruleTable.putClientProperty("terminateEditOnFocusLost", Boolean.TRUE);
        // An imported rule file can come from another person. Show its text, never HTML.
        DefaultTableCellRenderer plain = new DefaultTableCellRenderer();
        plain.putClientProperty("html.disable", Boolean.TRUE);
        ruleTable.setDefaultRenderer(String.class, plain);

        JPanel buttons = new JPanel();
        buttons.add(
                Ui.button(
                        "options.add",
                        e -> rules.addRow(new Object[] {true, "crimson-rule", "MEDIUM", ""})));
        buttons.add(
                Ui.button(
                        "options.remove",
                        e -> {
                            int row = ruleTable.getSelectedRow();
                            if (row >= 0) {
                                stopEditing();
                                rules.removeRow(row);
                            }
                        }));
        buttons.add(Ui.button("options.import", e -> importRules()));

        JPanel bottom = new JPanel(new BorderLayout());
        JPanel lists = new JPanel(new GridLayout(1, 2, 4, 0));
        lists.add(titled("options.disabled", disabled));
        lists.add(titled("options.enabled", enabled));
        bottom.add(lists, BorderLayout.CENTER);
        bottom.add(buttons, BorderLayout.SOUTH);

        JPanel panel = new JPanel(new BorderLayout());
        panel.add(new JScrollPane(ruleTable), BorderLayout.CENTER);
        panel.add(bottom, BorderLayout.SOUTH);
        return panel;
    }

    /** Puts a label above a text area. */
    private static JPanel titled(String key, JTextArea area) {
        JPanel panel = new JPanel(new BorderLayout());
        panel.add(new WrapText(Msg.get(key)), BorderLayout.NORTH);
        panel.add(new JScrollPane(area), BorderLayout.CENTER);
        return panel;
    }

    /** Reads the ids of a text area, one on each line. */
    private static Set<String> lines(JTextArea area) {
        Set<String> result = new LinkedHashSet<>();
        area.getText()
                .lines()
                .map(String::trim)
                .filter(l -> !l.isEmpty())
                .forEach(result::add);
        return result;
    }

    private void importRules() {
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        try {
            Path file = chooser.getSelectedFile().toPath();
            if (Files.size(file) > 1024 * 1024) {
                throw new IOException(Msg.get("options.importLarge"));
            }
            SecretRules.parse(Files.readString(file, StandardCharsets.UTF_8)).forEach(this::addRow);
        } catch (IOException | IllegalArgumentException e) {
            JOptionPane.showMessageDialog(this, e.getMessage());
        }
    }

    private void addRow(SecretRules.Rule rule) {
        rules.addRow(
                new Object[] {
                    rule.enabled(), rule.name(), rule.severity().name(), rule.regex()
                });
    }

    private JPanel alertsPanel() {
        JPanel panel = new JPanel(new GridBagLayout());
        int y = 0;
        for (AlertType type : AlertType.values()) {
            JCheckBox box = new JCheckBox(type.ref() + "  " + Msg.get(type.key() + ".name"));
            alerts.put(type, box);
            row(panel, y++, null, box);
        }
        return panel;
    }

    private void stopEditing() {
        if (ruleTable.isEditing()) {
            ruleTable.getCellEditor().stopCellEditing();
        }
    }

    @Override
    public void initParam(Object obj) {
        WasmCore core = extension.core();
        WasmSettings s = core.settings();
        maxModule.setValue(s.maxModuleMb());
        queue.setValue(s.queueMemoryMb());
        seconds.setValue(s.analysisSeconds());
        minLength.setValue(s.minStringLength());
        maxStrings.setValue(s.maxStrings());
        storeLimit.setValue(s.storeLimitMb());
        derivedKb.setValue(s.derivedTextKb());
        codeStrings.setSelected(s.includeCodeStrings());
        derived.setSelected(s.derivedRecords());
        masking.setSelected(s.masking());
        dark.setSelected(s.darkTheme());
        osv.setSelected(s.osvEnabled());
        osvCache.setValue(s.osvCacheDays());
        folder.setText(core.fileStore().folder().toString());
        Set<AlertType> on = s.enabledAlerts();
        alerts.forEach((type, box) -> box.setSelected(on.contains(type)));
        rules.setRowCount(0);
        core.rules().rules().forEach(this::addRow);
        disabled.setText(String.join("\n", core.rules().disabledBuiltIn()));
        enabled.setText(String.join("\n", core.rules().enabledBuiltIn()));
        osvDeny.setText(s.osvDenyPrefixes());
    }

    private List<SecretRules.Rule> ruleRows() {
        List<SecretRules.Rule> result = new ArrayList<>();
        for (int i = 0; i < rules.getRowCount(); i++) {
            String regex = String.valueOf(rules.getValueAt(i, 3));
            if (regex.isBlank()) {
                continue;
            }
            Pattern.compile(regex);
            result.add(
                    new SecretRules.Rule(
                            String.valueOf(rules.getValueAt(i, 1)),
                            regex,
                            Severity.valueOf(String.valueOf(rules.getValueAt(i, 2))),
                            Boolean.TRUE.equals(rules.getValueAt(i, 0))));
        }
        return result;
    }

    @Override
    public void validateParam(Object obj) throws Exception {
        stopEditing();
        ruleRows();
        Path target = Path.of(folder.getText().trim());
        if (!target.equals(extension.core().fileStore().folder())) {
            String problem = FileStore.check(target);
            if (problem != null) {
                throw new IOException(problem);
            }
        }
    }

    @Override
    public void saveParam(Object obj) throws Exception {
        WasmCore core = extension.core();
        WasmSettings s = core.settings();
        s.setMaxModuleMb((Integer) maxModule.getValue());
        s.setQueueMemoryMb((Integer) queue.getValue());
        s.setAnalysisSeconds((Integer) seconds.getValue());
        s.setMinStringLength((Integer) minLength.getValue());
        s.setMaxStrings((Integer) maxStrings.getValue());
        s.setStoreLimitMb((Integer) storeLimit.getValue());
        s.setDerivedTextKb((Integer) derivedKb.getValue());
        s.setIncludeCodeStrings(codeStrings.isSelected());
        s.setDerivedRecords(derived.isSelected());
        s.setMasking(masking.isSelected());
        s.setDarkTheme(dark.isSelected());
        s.setOsvEnabled(osv.isSelected());
        s.setOsvCacheDays((Integer) osvCache.getValue());
        s.setOsvDenyPrefixes(osvDeny.getText());
        alerts.forEach((type, box) -> s.setAlertEnabled(type, box.isSelected()));
        s.save();
        core.fileStore().setLimit(s.storeLimitBytes());
        core.rules().set(ruleRows(), lines(disabled), lines(enabled));
        extension.optionsSaved();

        Path target = Path.of(folder.getText().trim());
        if (!target.equals(core.fileStore().folder())) {
            boolean move =
                    JOptionPane.showConfirmDialog(
                                    this,
                                    Msg.get("options.move"),
                                    "Crimson Wasm",
                                    JOptionPane.YES_NO_OPTION)
                            == JOptionPane.YES_OPTION;
            changeFolder(core, target, move);
        }
    }

    /** Moves the files in the background. A large store takes a long time to read and check. */
    private static void changeFolder(WasmCore core, Path target, boolean move) {
        Thread thread =
                new Thread(
                        () -> {
                            try {
                                core.setModuleFolder(target, move);
                            } catch (IOException e) {
                                SwingUtilities.invokeLater(
                                        () ->
                                                JOptionPane.showMessageDialog(
                                                        null, e.getMessage()));
                            }
                        },
                        "ZAP-CrimsonWasm-move");
        thread.setDaemon(true);
        thread.start();
    }
}
