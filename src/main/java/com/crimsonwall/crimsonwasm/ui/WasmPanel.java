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
import com.crimsonwall.crimsonwasm.capture.Refetcher;
import com.crimsonwall.crimsonwasm.integration.HistoryMessages;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.model.WasmSection;
import com.crimsonwall.crimsonwasm.store.Exporter;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.Masker;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.awt.BorderLayout;
import java.io.BufferedWriter;
import java.io.File;
import java.io.IOException;
import java.io.Writer;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.function.Consumer;
import java.util.function.IntFunction;
import java.util.function.UnaryOperator;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JFileChooser;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JOptionPane;
import javax.swing.JPopupMenu;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JTextField;
import javax.swing.JToggleButton;
import javax.swing.JToolBar;
import javax.swing.JTree;
import javax.swing.SwingUtilities;
import javax.swing.Timer;
import javax.swing.tree.TreePath;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.extension.AbstractPanel;
import org.parosproxy.paros.extension.history.ExtensionHistory;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.model.SiteNode;
import org.parosproxy.paros.view.View;

/**
 * The work panel: a toolbar, the module table, the detail tabs and a status line. The panel only
 * reads the inventory. Slow work runs on one background thread.
 */
@SuppressWarnings("serial")
public class WasmPanel extends AbstractPanel {

    private static final Logger LOGGER = LogManager.getLogger(WasmPanel.class);

    private final ExtensionCrimsonWasm extension;
    private final ExecutorService executor =
            Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "ZAP-CrimsonWasm-ui");
                        t.setDaemon(true);
                        return t;
                    });
    /** Exports run on their own thread, so the module details still load. */
    private final ExecutorService exporter =
            Executors.newSingleThreadExecutor(
                    r -> {
                        Thread t = new Thread(r, "ZAP-CrimsonWasm-export");
                        t.setDaemon(true);
                        return t;
                    });

    /** The user sets this to stop a running export. */
    private final ExportJobs exports = new ExportJobs();

    private final JButton cancel = Ui.button("toolbar.cancelExport", e -> exports.cancelAll());
    private final AtomicBoolean refreshPending = new AtomicBoolean();
    private final Runnable listener = this::inventoryChanged;

    private final RowsModel modules =
            new RowsModel(
                    Ui.columns(
                            "name", "kind", "size", "toolchain", "findings", "locations", "host",
                            "state"),
                    new Class<?>[] {
                        String.class, String.class, Long.class, String.class, Integer.class,
                        Integer.class, String.class, String.class
                    });
    private final JTable moduleTable;
    private final JTextField filter = new JTextField(20);
    private final JCheckBox hideFramework = new JCheckBox(Msg.get("toolbar.hideFramework"));
    private final JToggleButton reveal = new JToggleButton(Msg.get("toolbar.reveal"));
    private final JLabel status = new JLabel();
    private final JTabbedPane tabs = new JTabbedPane();
    private final List<DetailTab> detail = new ArrayList<>();
    private final DotNetTab dotNetTab;
    private final FunctionsTab functionsTab;
    private final ImportsExportsTab importsTab;
    private final SectionsTab sectionsTab;
    private final HexTab hexTab;
    private final LocationsTab locationsTab;
    private final Timer statusTimer;

    private List<ModuleEntry> rows = List.of();
    private String selectedId;
    private String shownSignature = "";
    private ModuleView view;
    private boolean updating;
    private int version;

    public WasmPanel(ExtensionCrimsonWasm extension) {
        this.extension = extension;
        setName("Crimson Wasm");
        setIcon(ExtensionCrimsonWasm.getIcon());
        setLayout(new BorderLayout());

        moduleTable =
                Ui.table(
                        modules,
                        c ->
                                c == 0
                                        ? WasmTheme.Role.KEY
                                        : c == 1 ? WasmTheme.Role.TYPE : WasmTheme.Role.PUNCTUATION,
                        this::theme);
        moduleTable.getColumnModel().getColumn(0).setPreferredWidth(220);

        OverviewTab overview = new OverviewTab(this);
        FindingsTab findings = new FindingsTab(this);
        StringsTab strings = new StringsTab(this);
        importsTab = new ImportsExportsTab(this);
        functionsTab = new FunctionsTab(this);
        dotNetTab = new DotNetTab(this);
        sectionsTab = new SectionsTab(this);
        hexTab = new HexTab(this);
        locationsTab = new LocationsTab(this);
        detail.addAll(
                List.of(
                        overview, findings, strings, importsTab, functionsTab, dotNetTab,
                        sectionsTab, hexTab, locationsTab));
        rebuildTabs(ModuleKind.WASM);

        JSplitPane split =
                new JSplitPane(JSplitPane.VERTICAL_SPLIT, new JScrollPane(moduleTable), tabs);
        split.setResizeWeight(0.3);
        add(toolbar(), BorderLayout.NORTH);
        add(split, BorderLayout.CENTER);
        add(status, BorderLayout.SOUTH);
        status.setOpaque(true);

        moduleTable
                .getSelectionModel()
                .addListSelectionListener(
                        e -> {
                            if (!e.getValueIsAdjusting() && !updating) {
                                int row = Ui.selectedRow(moduleTable);
                                selectedId = row < 0 ? null : rows.get(row).id();
                                loadSelected();
                            }
                        });
        statusTimer = new Timer(1000, e -> updateStatus());
        statusTimer.start();
        core().inventory().addListener(listener);
        applyTheme();
        refresh();
    }

    private JToolBar toolbar() {
        JToolBar bar = new JToolBar();
        bar.setFloatable(false);
        bar.add(Ui.button("toolbar.scan", e -> extension.historyScanner().start()));
        bar.add(Ui.button("toolbar.import", e -> importFile()));
        JButton export = Ui.button("toolbar.export", e -> {});
        export.addActionListener(e -> exportMenu().show(export, 0, export.getHeight()));
        bar.add(export);
        cancel.setEnabled(false);
        bar.add(cancel);
        bar.add(
                Ui.button(
                        "toolbar.refetch",
                        e -> {
                            Location l = locationsTab.current();
                            if (l != null) {
                                refetch(l);
                            }
                        }));
        bar.add(Ui.button("toolbar.deleteUnused", e -> deleteUnused()));
        bar.add(Ui.button("toolbar.clear", e -> clear()));
        bar.addSeparator();
        bar.add(new JLabel(Msg.get("toolbar.filter")));
        bar.add(filter);
        bar.add(hideFramework);
        reveal.setSelected(!core().settings().masking());
        bar.add(reveal);
        bar.add(Ui.button("toolbar.theme", e -> toggleTheme()));
        filter.addActionListener(e -> refresh());
        hideFramework.addActionListener(e -> refresh());
        reveal.addActionListener(e -> loadSelected());
        return bar;
    }

    WasmCore core() {
        return extension.core();
    }

    WasmTheme theme() {
        return WasmTheme.of(core() == null || core().settings().darkTheme());
    }

    /** Runs slow work outside the Swing thread. */
    void background(Runnable work) {
        try {
            executor.execute(
                    () -> {
                        try {
                            work.run();
                        } catch (RuntimeException e) {
                            LOGGER.warn("Crimson Wasm background work failed", e);
                        }
                    });
        } catch (RejectedExecutionException e) {
            LOGGER.debug("The panel is closed", e);
        }
    }

    /** Runs an export outside the Swing thread and the detail thread. */
    private void export(Consumer<BooleanSupplier> work) {
        AtomicBoolean cancelled = exports.start();
        cancel.setEnabled(true);
        try {
            exporter.execute(
                    () -> {
                        try {
                            work.accept(cancelled::get);
                        } catch (RuntimeException e) {
                            LOGGER.warn("Crimson Wasm export failed", e);
                        } finally {
                            exports.end(cancelled);
                            // Another export can still run, so keep the button on for it.
                            SwingUtilities.invokeLater(() -> cancel.setEnabled(exports.running()));
                        }
                    });
        } catch (RejectedExecutionException e) {
            exports.end(cancelled);
            LOGGER.debug("The panel is closed", e);
        }
    }

    private void inventoryChanged() {
        if (refreshPending.compareAndSet(false, true)) {
            SwingUtilities.invokeLater(
                    () -> {
                        refreshPending.set(false);
                        refresh();
                    });
        }
    }

    private static String host(ModuleEntry entry) {
        for (Location l : entry.locations()) {
            try {
                String host = URI.create(l.url()).getHost();
                if (host != null) {
                    return host;
                }
            } catch (IllegalArgumentException e) {
                LOGGER.debug("Cannot read the host of {}", l.url(), e);
            }
        }
        return "";
    }

    private void refresh() {
        WasmCore core = core();
        if (core == null) {
            return;
        }
        String needle = filter.getText().toLowerCase(java.util.Locale.ROOT);
        rows =
                core.inventory().modules().stream()
                        .filter(m -> !hideFramework.isSelected() || !m.isFrameworkAssembly())
                        .filter(
                                m ->
                                        needle.isEmpty()
                                                || (m.name() + " " + host(m) + " " + m.toolchain())
                                                        .toLowerCase(java.util.Locale.ROOT)
                                                        .contains(needle))
                        .toList();
        List<ModuleEntry> list = rows;
        updating = true;
        modules.set(
                list.size(),
                (r, c) -> {
                    ModuleEntry m = list.get(r);
                    return switch (c) {
                        case 0 -> m.name();
                        case 1 -> m.kind().name();
                        case 2 -> m.size();
                        case 3 -> m.toolchain();
                        case 4 -> m.findings().size();
                        case 5 -> m.locations().size();
                        case 6 -> host(m);
                        default -> Msg.get("state." + m.state().name());
                    };
                });
        ModuleEntry selected = null;
        for (int i = 0; i < list.size(); i++) {
            if (list.get(i).id().equals(selectedId)) {
                int at = moduleTable.convertRowIndexToView(i);
                moduleTable.setRowSelectionInterval(at, at);
                selected = list.get(i);
            }
        }
        updating = false;
        updateStatus();
        if (selected == null) {
            if (selectedId != null) {
                selectedId = null;
                loadSelected();
            }
        } else if (!signature(selected).equals(shownSignature)) {
            loadSelected();
        }
    }

    private static String signature(ModuleEntry m) {
        return m.id() + m.state() + m.hitCount() + "/" + m.findings().size() + m.notes();
    }

    private void updateStatus() {
        WasmCore core = core();
        if (core == null) {
            return;
        }
        String text =
                Msg.get(
                        "status.line",
                        core.inventory().size(),
                        core.inventory().locationCount(),
                        core.worker().pending());
        if (extension.historyScanner().isRunning()) {
            text +=
                    ", "
                            + Msg.get(
                                    "status.scan",
                                    extension.historyScanner().done(),
                                    extension.historyScanner().total());
        }
        String problem = core.fileStore().problem();
        if (problem != null) {
            text += ", " + Msg.get("status.nostore", problem);
            status.setBackground(theme().warningBackground);
            status.setForeground(theme().warningText);
        } else {
            status.setBackground(theme().statusBackground);
            status.setForeground(theme().statusText);
        }
        status.setText(text);
    }

    private void rebuildTabs(ModuleKind kind) {
        boolean dotNet = kind == ModuleKind.DOTNET_PE || kind == ModuleKind.DOTNET_WEBCIL;
        boolean pe = kind == ModuleKind.DOTNET_PE;
        java.awt.Component selected = tabs.getSelectedComponent();
        List<DetailTab> wanted =
                detail.stream()
                        .filter(t -> t != dotNetTab || dotNet)
                        .filter(
                                t ->
                                        !pe
                                                || (t != importsTab
                                                        && t != functionsTab
                                                        && t != sectionsTab))
                        .toList();
        if (tabs.getTabCount() == wanted.size()
                && wanted.stream().allMatch(t -> tabs.indexOfComponent(t) >= 0)) {
            return;
        }
        tabs.removeAll();
        for (DetailTab t : wanted) {
            String key = t.getClass().getSimpleName().replace("Tab", "");
            tabs.addTab(Msg.get("tab." + key), t);
        }
        if (selected != null && tabs.indexOfComponent(selected) >= 0) {
            tabs.setSelectedComponent(selected);
        }
    }

    private void loadSelected() {
        int job = ++version;
        String id = selectedId;
        boolean show = reveal.isSelected();
        if (id == null) {
            display(null);
            return;
        }
        background(
                () -> {
                    WasmCore core = core();
                    ModuleEntry entry = core == null ? null : core.inventory().get(id);
                    if (entry == null) {
                        return;
                    }
                    byte[] data = core.bytes(id);
                    AnalysisResult result = data == null ? null : core.analysis(id);
                    List<ModuleEntry> others =
                            core.inventory().otherModulesAtSameUrls(id).stream()
                                    .map(core.inventory()::get)
                                    .filter(m -> m != null)
                                    .toList();
                    AnalysisResult previous = null;
                    Masker previousMasker = null;
                    if (!others.isEmpty()) {
                        String other = others.get(0).id();
                        previous = core.analysis(other);
                        previousMasker = core.masker(other, core.bytes(other));
                    }
                    ModuleView loaded =
                            new ModuleView(
                                    entry,
                                    result,
                                    data,
                                    core.masker(id, data),
                                    show,
                                    others,
                                    previous,
                                    previousMasker);
                    SwingUtilities.invokeLater(
                            () -> {
                                if (job == version) {
                                    display(loaded);
                                }
                            });
                });
    }

    private void display(ModuleView loaded) {
        view = loaded;
        shownSignature = loaded == null ? "" : signature(loaded.entry());
        if (loaded != null) {
            rebuildTabs(loaded.entry().kind());
        }
        detail.forEach(t -> t.show(loaded));
        applyTheme();
    }

    /** Selects a module, for the context menu. */
    public void open(String id, String url) {
        setTabFocus();
        if (id == null) {
            message(Msg.get("open.none", url));
            return;
        }
        filter.setText("");
        hideFramework.setSelected(false);
        selectedId = id;
        refresh();
        loadSelected();
    }

    void showHex(long offset, int length) {
        if (offset >= 0) {
            tabs.setSelectedComponent(hexTab);
            hexTab.goTo(offset, length);
        }
    }

    private void toggleTheme() {
        core().settings().setDarkTheme(!core().settings().darkTheme());
        core().settings().save();
        applyTheme();
        // The WAT colours come from the document, so build them again.
        functionsTab.show(view);
    }

    /** Reads the masking and theme options again. */
    public void settingsChanged() {
        reveal.setSelected(!core().settings().masking());
        applyTheme();
        loadSelected();
    }

    /** Applies the saved theme to all open tabs. */
    public void applyTheme() {
        WasmTheme theme = theme();
        theme.apply(this);
        detail.forEach(theme::apply);
        hexTab.setTheme(theme);
        updateStatus();
        repaint();
    }

    void showInHistory(Location location) {
        HistoryReference ref = HistoryMessages.reference(location.historyId());
        ExtensionHistory history =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionHistory.class);
        if (ref == null || history == null) {
            message(Msg.get("locations.nohistory"));
            return;
        }
        history.showInHistory(ref);
    }

    void showInSites(Location location) {
        HistoryReference ref = HistoryMessages.reference(location.historyId());
        SiteNode node = null;
        try {
            if (ref != null) {
                node = Model.getSingleton().getSession().getSiteTree().findNode(ref.getHttpMessage());
            }
        } catch (Exception e) {
            LOGGER.debug("Cannot find the site node", e);
        }
        if (node == null) {
            message(Msg.get("locations.nosite"));
            return;
        }
        JTree tree = View.getSingleton().getSiteTreePanel().getTreeSite();
        TreePath path = new TreePath(node.getPath());
        View.getSingleton().getSiteTreePanel().setTabFocus();
        tree.setSelectionPath(path);
        tree.scrollPathToVisible(path);
    }

    void refetch(Location location) {
        if (!Refetcher.allowed(location.url())) {
            message(Msg.get("refetch.mode"));
            return;
        }
        background(
                () -> {
                    try {
                        HistoryReference ref = HistoryMessages.reference(location.historyId());
                        Refetcher.refetch(
                                core(), ref == null ? null : ref.getHttpMessage(), location.url());
                    } catch (Exception e) {
                        LOGGER.warn("Cannot refetch {}", location.url(), e);
                        SwingUtilities.invokeLater(
                                () -> message(Msg.get("refetch.failed", e.getMessage())));
                    }
                });
    }

    private void message(String text) {
        JOptionPane.showMessageDialog(this, text, "Crimson Wasm", JOptionPane.INFORMATION_MESSAGE);
    }

    private boolean confirm(String text) {
        return JOptionPane.showConfirmDialog(
                        this, text, "Crimson Wasm", JOptionPane.OK_CANCEL_OPTION)
                == JOptionPane.OK_OPTION;
    }

    private void deleteUnused() {
        if (confirm(Msg.get("confirm.deleteUnused", core().fileStore().folder()))) {
            background(
                    () -> {
                        int count = core().deleteUnusedFiles();
                        SwingUtilities.invokeLater(
                                () -> message(Msg.get("deleted.files", count)));
                    });
        }
    }

    private void clear() {
        if (confirm(Msg.get("confirm.clear"))) {
            background(extension::clearInventory);
        }
    }

    private void importFile() {
        JFileChooser chooser = new JFileChooser();
        if (chooser.showOpenDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        background(
                () -> {
                    try {
                        boolean accepted =
                                file.length() <= core().settings().maxModuleBytes()
                                        && core().submit(
                                                        Files.readAllBytes(file.toPath()),
                                                        file.toURI().toString())
                                                != null;
                        if (!accepted) {
                            SwingUtilities.invokeLater(() -> message(Msg.get("import.rejected")));
                        }
                    } catch (IOException e) {
                        SwingUtilities.invokeLater(() -> message(e.getMessage()));
                    }
                });
    }

    JPopupMenu exportMenu() {
        JPopupMenu menu = new JPopupMenu();
        item(menu, "export.module", this::exportModule);
        item(menu, "export.all", this::exportAll);
        item(menu, "export.json", this::exportJson);
        item(menu, "export.csv", this::exportStrings);
        item(menu, "export.watAll", () -> exportWat(-1));
        item(
                menu,
                "export.copySha",
                () -> {
                    if (view != null) {
                        Ui.copy(view.entry().id());
                    }
                });
        item(
                menu,
                "export.copyUrl",
                () -> {
                    Location l = locationsTab.current();
                    if (l != null) {
                        Ui.copy(l.url());
                    }
                });
        return menu;
    }

    private static void item(JPopupMenu menu, String key, Runnable action) {
        JMenuItem item = new JMenuItem(Msg.get(key));
        item.addActionListener(e -> action.run());
        menu.add(item);
    }

    private interface FileWork {
        void write(Path file, BooleanSupplier cancelled) throws IOException;
    }

    private void save(String suggested, FileWork work) {
        JFileChooser chooser = new JFileChooser();
        chooser.setSelectedFile(new File(suggested));
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        File file = chooser.getSelectedFile();
        if (file.exists() && !confirm(Msg.get("confirm.overwrite", file.getName()))) {
            return;
        }
        export(
                cancelled -> {
                    try {
                        work.write(file.toPath(), cancelled);
                    } catch (IOException e) {
                        SwingUtilities.invokeLater(() -> message(e.getMessage()));
                    }
                });
    }

    private void exportModule() {
        ModuleView v = view;
        if (v != null && v.data() != null) {
            save(Exporter.fileName(v.entry()), (file, cancelled) -> Files.write(file, v.data()));
        }
    }

    private void exportAll() {
        JFileChooser chooser = new JFileChooser();
        chooser.setFileSelectionMode(JFileChooser.DIRECTORIES_ONLY);
        if (chooser.showSaveDialog(this) != JFileChooser.APPROVE_OPTION) {
            return;
        }
        Path folder = chooser.getSelectedFile().toPath();
        export(
                cancelled -> {
                    int count = 0;
                    for (ModuleEntry m : core().inventory().modules()) {
                        if (cancelled.getAsBoolean()) {
                            break;
                        }
                        byte[] data = m.isPlaceholder() ? null : core().bytes(m.id());
                        if (data == null) {
                            continue;
                        }
                        try {
                            Files.write(folder.resolve(Exporter.fileName(m)), data);
                            count++;
                        } catch (IOException e) {
                            LOGGER.warn("Cannot export {}", m.id(), e);
                        }
                    }
                    int written = count;
                    SwingUtilities.invokeLater(() -> message(Msg.get("exported.files", written)));
                });
    }

    private void exportJson() {
        ModuleView v = view;
        if (v != null) {
            save(
                    Exporter.fileName(v.entry()) + ".json",
                    (file, cancelled) ->
                            Files.writeString(
                                    file,
                                    Exporter.json(v.entry(), v.masker(), v.data(), v.reveal()),
                                    StandardCharsets.UTF_8));
        }
    }

    private void exportStrings() {
        ModuleView v = view;
        if (v != null && v.result() != null) {
            save(
                    Exporter.fileName(v.entry()) + ".csv",
                    (file, cancelled) -> {
                        try (BufferedWriter out = Files.newBufferedWriter(file)) {
                            Exporter.csv(out, v.result().strings(), v.masker(), v.reveal());
                        }
                    });
        }
    }

    void exportSection(WasmSection section) {
        ModuleView v = view;
        if (v == null || v.data() == null) {
            return;
        }
        int from = (int) Math.max(0, Math.min(section.offset(), v.data().length));
        int to = (int) Math.min(v.data().length, from + section.size());
        save(
                Exporter.baseName(v.shown(section.name())) + ".bin",
                (file, cancelled) -> Files.write(file, Arrays.copyOfRange(v.data(), from, to)));
    }

    /** Writes the WAT text of one function, or of all functions when the index is negative. */
    void exportWat(int index) {
        ModuleView v = view;
        if (v == null || v.data() == null || v.result() == null) {
            return;
        }
        save(
                Exporter.fileName(v.entry()) + (index < 0 ? "" : "-func" + index) + ".wat",
                (file, cancelled) -> {
                    try (Writer out = Files.newBufferedWriter(file)) {
                        writeWat(
                                out,
                                // Parse the module one time for all functions.
                                core().engine().functionPrinter(v.data()),
                                FunctionIndex.rows(v.result()),
                                index,
                                v::shown,
                                cancelled);
                    }
                });
    }

    /**
     * Writes the WAT text of the chosen functions to a stream.
     *
     * @param index the function index, or a negative value for all local functions
     */
    static void writeWat(
            Writer out,
            IntFunction<String> printer,
            List<FunctionIndex.Row> rows,
            int index,
            UnaryOperator<String> shown,
            BooleanSupplier cancelled)
            throws IOException {
        for (FunctionIndex.Row row : rows) {
            if (cancelled.getAsBoolean()) {
                out.write(";; The export was cancelled.\n");
                return;
            }
            if (index < 0 ? !row.imported() : row.index() == index) {
                out.write(shown.apply(printer.apply(row.index())));
                out.write("\n");
            }
        }
    }

    /** Stops the timer and the thread, and removes the listener. */
    public void cleanup() {
        statusTimer.stop();
        if (core() != null) {
            core().inventory().removeListener(listener);
        }
        executor.shutdownNow();
        exports.cancelAll();
        exporter.shutdownNow();
    }
}
