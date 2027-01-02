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

import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JList;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JSplitPane;
import javax.swing.JTabbedPane;
import javax.swing.JTable;
import javax.swing.JToggleButton;
import javax.swing.JToolBar;
import javax.swing.JViewport;
import javax.swing.text.JTextComponent;

/**
 * All colours of CrimsonWasm, from section 7.1 of the development plan. No other class holds colour
 * values. One colour has one meaning in all views.
 */
public final class WasmTheme {

    /** The content colour roles. */
    public enum Role {
        KEY,
        STRING,
        NUMBER,
        TYPE,
        LINK,
        PUNCTUATION,
        OFFSET
    }

    public static final WasmTheme DARK =
            new WasmTheme(
                    true, 0x282C34, 0x32363E, 0x21252B, 0xB4BCC8, 0x373B43, 0xF07178, 0x3E444F,
                    0xE8ECF2, 0x2B2F36, 0xE8ECF2, 0x1C1F25, 0x3C4048, 0xBE4856, 0x46371E,
                    0xFFDC96, 0xE06C75, 0x98C37F, 0xD19A66, 0xC678DD, 0x569CD6, 0xABB2BF,
                    0x5C6370, 0xE85C5C, 0xD19A66, 0x569CD6, 0xABB2BF);

    public static final WasmTheme LIGHT =
            new WasmTheme(
                    false, 0xFFFFFF, 0xF3F3F7, 0xECECF2, 0x373C46, 0xE6E6EE, 0xAA2034, 0xFFFFFF,
                    0x20242C, 0xFFFFFF, 0x20242C, 0xC6C8D2, 0xC8C8C8, 0xAA2034, 0xFFF0C8,
                    0x6E4600, 0xB41428, 0x000080, 0x783C14, 0x782878, 0x2850B4, 0x505050,
                    0x787878, 0x8C1E5A, 0x783C14, 0x2850B4, 0x505050);

    public final boolean dark;
    public final Color background;
    public final Color toolbar;
    public final Color statusBackground;
    public final Color statusText;
    public final Color sectionBackground;
    public final Color sectionTitle;
    public final Color button;
    public final Color buttonText;
    public final Color field;
    public final Color fieldText;
    public final Color border;
    public final Color divider;
    public final Color accent;
    public final Color warningBackground;
    public final Color warningText;
    public final Color selection = new Color(0x587AB2);
    public final Color match = new Color(0xFF, 0xC8, 0x00, 90);
    public final Color currentMatch = new Color(0xFF, 0x78, 0x00, 140);
    private final Color[] roles;
    private final Color[] risks;

    private WasmTheme(boolean dark, int... c) {
        this.dark = dark;
        int i = 0;
        background = new Color(c[i++]);
        toolbar = new Color(c[i++]);
        statusBackground = new Color(c[i++]);
        statusText = new Color(c[i++]);
        sectionBackground = new Color(c[i++]);
        sectionTitle = new Color(c[i++]);
        button = new Color(c[i++]);
        buttonText = new Color(c[i++]);
        field = new Color(c[i++]);
        fieldText = new Color(c[i++]);
        border = new Color(c[i++]);
        divider = new Color(c[i++]);
        accent = new Color(c[i++]);
        warningBackground = new Color(c[i++]);
        warningText = new Color(c[i++]);
        roles = new Color[Role.values().length];
        for (int r = 0; r < roles.length; r++) {
            roles[r] = new Color(c[i++]);
        }
        risks = new Color[] {new Color(c[i++]), new Color(c[i++]), new Color(c[i++]), new Color(c[i])};
    }

    public static WasmTheme of(boolean dark) {
        return dark ? DARK : LIGHT;
    }

    public Color color(Role role) {
        return roles[role.ordinal()];
    }

    /** Returns the colour of a severity name: HIGH, MEDIUM, LOW or INFO. */
    public Color risk(String severity) {
        return switch (severity) {
            case "HIGH" -> risks[0];
            case "MEDIUM" -> risks[1];
            case "LOW" -> risks[2];
            default -> risks[3];
        };
    }

    /**
     * Returns the hex view colour of a section id: custom and header, type and function, import and
     * export, code, data, and all other sections.
     */
    public Color section(int id) {
        return switch (id) {
            case 0 -> color(Role.KEY);
            case 1, 3 -> color(Role.TYPE);
            case 2, 7 -> color(Role.LINK);
            case 10 -> color(Role.NUMBER);
            case 11 -> color(Role.STRING);
            default -> color(Role.PUNCTUATION);
        };
    }

    /** Sets the colours of a component and all its children. */
    public void apply(Component component) {
        if (component instanceof JTable table) {
            table.setBackground(background);
            table.setForeground(color(Role.PUNCTUATION));
            table.setSelectionBackground(selection);
            table.setSelectionForeground(Color.WHITE);
            table.setGridColor(divider);
            table.getTableHeader().setBackground(toolbar);
            table.getTableHeader().setForeground(buttonText);
        } else if (component instanceof JTextComponent text) {
            text.setBackground(field);
            text.setForeground(fieldText);
            text.setCaretColor(fieldText);
            text.setSelectionColor(selection);
        } else if (component instanceof JButton
                || component instanceof JToggleButton && !(component instanceof JCheckBox)) {
            component.setBackground(button);
            component.setForeground(buttonText);
            // FlatLaf paints a grey button white. Give it the colours of the theme. Other looks
            // ignore this.
            ((JComponent) component)
                    .putClientProperty(
                            "FlatLaf.style",
                            dark
                                    ? "disabledBackground: #32363e; disabledText: #7d8592"
                                    : "disabledBackground: #f3f3f7; disabledText: #969aa4");
        } else if (component instanceof JComboBox || component instanceof JList) {
            component.setBackground(field);
            component.setForeground(fieldText);
        } else if (component instanceof JToolBar) {
            component.setBackground(toolbar);
        } else if (component instanceof JPanel
                || component instanceof JViewport
                || component instanceof JScrollPane
                || component instanceof JSplitPane
                || component instanceof JTabbedPane
                || component instanceof HexView) {
            component.setBackground(background);
            component.setForeground(color(Role.PUNCTUATION));
        } else if (component instanceof JLabel || component instanceof JCheckBox) {
            component.setForeground(buttonText);
        }
        if (component instanceof JTabbedPane tabs) {
            // The look has light colours for focus and mouse. Light text is not readable on them.
            tabs.putClientProperty(
                    "FlatLaf.style",
                    String.format(
                            "focusColor: #%1$06x; selectedBackground: #%1$06x; "
                                    + "hoverColor: #%2$06x; selectedForeground: #%3$06x",
                            background.getRGB() & 0xffffff,
                            sectionBackground.getRGB() & 0xffffff,
                            buttonText.getRGB() & 0xffffff));
        }
        if (component instanceof JScrollPane pane) {
            pane.setBorder(BorderFactory.createLineBorder(border));
        }
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) {
                apply(child);
            }
        }
    }
}
