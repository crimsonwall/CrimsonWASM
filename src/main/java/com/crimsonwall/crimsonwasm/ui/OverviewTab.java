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
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.CustomSection;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.model.WasmString;
import com.crimsonwall.crimsonwasm.store.Masker;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.awt.BorderLayout;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.function.Function;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextArea;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

/** Metadata, toolchain, versions, warnings, a comparison and the user notes. */
@SuppressWarnings("serial")
final class OverviewTab extends DetailTab {

    private final JTextArea text = new JTextArea();
    private final JTextField notes = new JTextField();
    private String id;
    private volatile int version;

    OverviewTab(WasmPanel owner) {
        super(owner);
        text.setEditable(false);
        add(new JScrollPane(text), BorderLayout.CENTER);
        JPanel bottom = new JPanel(new BorderLayout(4, 0));
        bottom.add(new JLabel(Msg.get("overview.notes")), BorderLayout.WEST);
        bottom.add(notes, BorderLayout.CENTER);
        bottom.add(Ui.button("overview.save", e -> saveNotes()), BorderLayout.EAST);
        add(bottom, BorderLayout.SOUTH);
    }

    private void saveNotes() {
        String value = notes.getText();
        String target = id;
        if (target != null) {
            owner.background(
                    () -> owner.core().inventory().update(target, m -> m.setNotes(value)));
        }
    }

    @Override
    void show(ModuleView view) {
        id = view == null ? null : view.entry().id();
        notes.setText(view == null ? "" : view.entry().notes());
        int job = ++version;
        if (view == null) {
            text.setText("");
            return;
        }
        // The comparison masks many strings, so it runs in the background.
        text.setText(Msg.get("loading"));
        owner.background(
                () -> {
                    // A newer selection makes this job useless.
                    if (job != version) {
                        return;
                    }
                    String description = describe(view);
                    SwingUtilities.invokeLater(
                            () -> {
                                if (job == version) {
                                    text.setText(description);
                                    text.setCaretPosition(0);
                                }
                            });
                });
    }

    private static void line(StringBuilder sb, String key, Object value) {
        sb.append(Msg.get("overview." + key)).append(": ").append(value).append('\n');
    }

    static String describe(ModuleView view) {
        ModuleEntry e = view.entry();
        StringBuilder sb = new StringBuilder();
        line(sb, "sha", e.isPlaceholder() ? "-" : e.id());
        line(sb, "size", e.size());
        line(sb, "kind", e.kind());
        line(sb, "state", Msg.get("state." + e.state().name()));
        line(sb, "toolchain", view.shown(e.toolchain()));
        line(sb, "reason", view.shown(e.toolchainReason()));
        if (!e.assemblyName().isEmpty()) {
            line(sb, "assembly", view.shown(e.assemblyName() + " " + e.assemblyVersion()));
        }
        AnalysisResult r = view.result();
        if (r != null) {
            line(sb, "wasmVersion", r.wasmVersion());
            line(sb, "functions", r.functionCount());
            if (r.memory() != null) {
                line(sb, "memory", r.memory().min() + " / " + r.memory().max());
            }
            if (r.table() != null) {
                line(sb, "table", r.table().min() + " / " + r.table().max());
            }
            line(sb, "start", r.startFunction() < 0 ? "-" : r.startFunction());
            for (CustomSection c : r.customSections()) {
                sb.append('\n').append(view.shown(c.name())).append('\n');
                c.fields()
                        .forEach(
                                (k, v) ->
                                        sb.append("  ")
                                                .append(view.shown(k))
                                                .append(": ")
                                                .append(view.shown(v))
                                                .append('\n'));
            }
        } else if (!e.isPlaceholder()) {
            sb.append('\n').append(Msg.get("overview.nobytes")).append('\n');
        }
        if (!e.versions().isEmpty()) {
            sb.append('\n').append(Msg.get("overview.versions")).append('\n');
            for (VersionInfo v : e.versions()) {
                sb.append("  ")
                        .append(view.shown(v.component() + " " + v.version()))
                        .append("  [")
                        .append(v.confidence())
                        .append(", ")
                        .append(view.shown(v.source()))
                        .append("]\n");
            }
        }
        if (e.partial() || !e.warnings().isEmpty()) {
            sb.append('\n').append(Msg.get("overview.warnings")).append('\n');
            e.warnings().forEach(w -> sb.append("  ").append(view.shown(w)).append('\n'));
        }
        if (!view.others().isEmpty()) {
            sb.append('\n').append(Msg.get("overview.changed")).append('\n');
            view.others()
                    .forEach(
                            o ->
                                    sb.append("  ")
                                            .append(o.id(), 0, 12)
                                            .append("  ")
                                            .append(o.name())
                                            .append(" (")
                                            .append(o.size())
                                            .append(")\n"));
        }
        if (r != null && view.previous() != null) {
            AnalysisResult p = view.previous();
            sb.append('\n').append(Msg.get("overview.compare")).append('\n');
            // Each module has its own findings, so each has its own masker.
            names(sb, "sections", view, p.sections(), r.sections(), x -> x.name() + " " + x.size());
            names(sb, "imports", view, p.imports(), r.imports(), x -> x.module() + "." + x.name());
            names(sb, "exports", view, p.exports(), r.exports(), x -> x.name());
            difference(
                    sb,
                    "strings",
                    p.strings().stream().map(s -> shown(view, view.previousMasker(), s)).toList(),
                    r.strings().stream().map(s -> shown(view, view.masker(), s)).toList(),
                    value -> value);
        }
        return sb.toString();
    }

    /** Returns the text of one string, masked unless the user asked to see secrets. */
    private static String shown(ModuleView view, Masker masker, WasmString string) {
        return view.reveal() ? string.value() : masker.mask(string);
    }

    /** Returns the module text, masked unless the user asked to see secrets. */
    private static String shown(ModuleView view, Masker masker, String text) {
        return view.reveal() ? text : masker.mask(text);
    }

    /** Compares the names of two modules. Each module hides its own secrets. */
    private static <T> void names(
            StringBuilder sb,
            String key,
            ModuleView view,
            List<T> before,
            List<T> after,
            Function<T, String> name) {
        difference(
                sb,
                key,
                before.stream()
                        .map(x -> shown(view, view.previousMasker(), name.apply(x)))
                        .toList(),
                after.stream().map(x -> shown(view, view.masker(), name.apply(x))).toList(),
                value -> value);
    }

    private static <T> void difference(
            StringBuilder sb, String key, List<T> before, List<T> after, Function<T, String> name) {
        Set<String> old = new HashSet<>();
        before.forEach(x -> old.add(name.apply(x)));
        Set<String> now = new HashSet<>();
        after.forEach(x -> now.add(name.apply(x)));
        List<String> added = now.stream().filter(x -> !old.contains(x)).sorted().toList();
        List<String> removed = old.stream().filter(x -> !now.contains(x)).sorted().toList();
        sb.append("  ")
                .append(Msg.get("overview." + key))
                .append(": +")
                .append(added.size())
                .append(" -")
                .append(removed.size())
                .append('\n');
        added.stream().limit(20).forEach(x -> sb.append("    + ").append(x).append('\n'));
        removed.stream().limit(20).forEach(x -> sb.append("    - ").append(x).append('\n'));
    }
}
