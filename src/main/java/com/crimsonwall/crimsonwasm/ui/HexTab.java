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
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.nio.charset.StandardCharsets;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;

/** The hex view with go to offset, find and copy. */
@SuppressWarnings("serial")
final class HexTab extends DetailTab {

    private static final int MAX_COPY = 1024 * 1024;

    private final HexView view = new HexView();
    private final JTextField offset = new JTextField(10);
    private final JTextField find = new JTextField(20);
    private final JLabel message = new JLabel();
    private int search;

    HexTab(WasmPanel owner) {
        super(owner);
        JPanel bar = new JPanel(new FlowLayout(FlowLayout.LEFT));
        bar.add(new JLabel(Msg.get("hex.goto")));
        bar.add(offset);
        bar.add(new JLabel(Msg.get("hex.find")));
        bar.add(find);
        bar.add(Ui.button("hex.copyHex", e -> copy(0)));
        bar.add(Ui.button("hex.copyText", e -> copy(1)));
        bar.add(Ui.button("hex.copyC", e -> copy(2)));
        bar.add(message);
        add(bar, BorderLayout.NORTH);
        add(new JScrollPane(view), BorderLayout.CENTER);

        offset.addActionListener(
                e -> {
                    long at = HexSupport.parseOffset(offset.getText());
                    message.setText(
                            at < 0 || at >= view.data().length ? Msg.get("hex.badoffset") : "");
                    view.show(at, 1);
                });
        find.addActionListener(e -> findNext());
    }

    private void findNext() {
        byte[] needle = HexSupport.needle(find.getText());
        int from = view.selectionStart() < 0 ? 0 : view.selectionStart() + 1;
        byte[] data = view.data();
        int job = ++search;
        message.setText(Msg.get("loading"));
        // A large module with a repeated pattern is slow to search.
        owner.background(
                () -> {
                    int at = HexSupport.find(data, needle, from);
                    SwingUtilities.invokeLater(
                            () -> {
                                if (job != search) {
                                    return;
                                }
                                message.setText(
                                        at < 0
                                                ? Msg.get("hex.notfound")
                                                : String.format("0x%08x", at));
                                if (at >= 0) {
                                    view.show(at, needle.length);
                                }
                            });
                });
    }

    private void copy(int format) {
        int start = view.selectionStart();
        int length = Math.min(view.selectionLength(), MAX_COPY);
        if (start < 0) {
            return;
        }
        byte[] data = view.data();
        Ui.copy(
                switch (format) {
                    case 0 -> HexSupport.asHex(data, start, length);
                    case 1 -> new String(data, start, length, StandardCharsets.UTF_8);
                    default -> HexSupport.asCArray(data, start, length);
                });
    }

    void goTo(long at, int length) {
        view.show(at, length);
    }

    void setTheme(WasmTheme theme) {
        view.setTheme(theme);
    }

    @Override
    void show(ModuleView module) {
        // A running search belongs to the old module.
        search++;
        message.setText("");
        view.setData(
                module == null ? null : module.data(),
                module == null || module.result() == null ? null : module.result().sections());
    }
}
