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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import javax.swing.JButton;
import javax.swing.JPanel;
import javax.swing.JToggleButton;
import java.awt.Color;
import java.awt.Component;
import java.awt.Container;
import java.awt.Graphics2D;
import java.awt.event.MouseEvent;
import java.awt.image.BufferedImage;
import java.io.File;
import java.net.URL;
import java.net.URLClassLoader;
import java.util.ArrayList;
import java.util.List;
import javax.imageio.ImageIO;
import javax.swing.AbstractButton;
import javax.swing.JCheckBox;
import javax.swing.JRadioButton;
import javax.swing.JTabbedPane;
import javax.swing.LookAndFeel;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import org.junit.jupiter.api.Test;

/** Grey buttons must have the colours of the panel in the look of ZAP, in both themes. */
class DisabledButtonLookTest {

    @Test
    void greyButtonsHaveThePanelColours() throws Exception {
        LookAndFeel before = UIManager.getLookAndFeel();
        List<String> wrong = new ArrayList<>();
        SwingUtilities.invokeAndWait(
                () -> {
                    try {
                        flatLook();
                        for (boolean light : new boolean[] {false, true}) {
                            JPanel panel = new JPanel();
                            JButton button = new JButton("CW button");
                            JToggleButton toggle = new JToggleButton("CW toggle");
                            button.setEnabled(false);
                            toggle.setEnabled(false);
                            panel.add(button);
                            panel.add(toggle);
                            WasmTheme.of(!light).apply(panel);
                            paint(panel, light ? "light" : "dark");
                            assertEquals(2, check(panel, !light, wrong));
                        }
                        UIManager.setLookAndFeel(before);
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                });
        assertEquals(List.of(), wrong);
    }

    /** A tab pane that has the keyboard focus, which a test with no window cannot give. */
    private static JTabbedPane focusedTabs() {
        JTabbedPane tabs =
                new JTabbedPane() {
                    private static final long serialVersionUID = 1L;

                    @Override
                    public boolean hasFocus() {
                        return true;
                    }
                };
        tabs.addTab("CW selected tab", new JPanel());
        tabs.addTab("CW other tab", new JPanel());
        return tabs;
    }

    /** The contrast of the title of a tab to its background, by the WCAG rule. 1 is none. */
    private static double contrast(JTabbedPane tabs, int at) {
        tabs.setSize(400, 120);
        tabs.doLayout();
        BufferedImage image = new BufferedImage(400, 120, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = image.createGraphics();
        tabs.paint(g);
        g.dispose();
        java.awt.Rectangle tab = tabs.getBoundsAt(at);
        double back = luminance(image.getRGB(tab.x + 4, tab.y + tab.height / 2));
        double best = 1;
        // Only the part with the text. The line below the tab is not text.
        for (int x = tab.x + 8; x < tab.x + tab.width - 8; x++) {
            for (int y = tab.y + 5; y < tab.y + tab.height - 6; y++) {
                double ink = luminance(image.getRGB(x, y));
                best = Math.max(best, (Math.max(ink, back) + 0.05) / (Math.min(ink, back) + 0.05));
            }
        }
        return best;
    }

    private static double luminance(int rgb) {
        double sum = 0;
        double[] weight = {0.2126, 0.7152, 0.0722};
        for (int i = 0; i < 3; i++) {
            double c = ((rgb >> (16 - 8 * i)) & 0xff) / 255.0;
            sum += weight[i] * (c <= 0.03928 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4));
        }
        return sum;
    }

    /** Puts the mouse over a tab. */
    private static void hover(JTabbedPane tabs, int at) {
        java.awt.Rectangle tab = tabs.getBoundsAt(at);
        for (int id : new int[] {MouseEvent.MOUSE_ENTERED, MouseEvent.MOUSE_MOVED}) {
            tabs.dispatchEvent(
                    new MouseEvent(
                            tabs,
                            id,
                            0,
                            0,
                            tab.x + tab.width / 2,
                            tab.y + tab.height / 2,
                            0,
                            false));
        }
    }

    @Test
    void theTabTitlesAreReadableWithFocusAndUnderTheMouse() throws Exception {
        LookAndFeel before = UIManager.getLookAndFeel();
        List<String> low = new ArrayList<>();
        SwingUtilities.invokeAndWait(
                () -> {
                    try {
                        flatLook();
                        for (boolean light : new boolean[] {false, true}) {
                            String theme = light ? "light" : "dark";
                            JTabbedPane tabs = focusedTabs();
                            WasmTheme.of(!light).apply(tabs);
                            double selected = contrast(tabs, 0);
                            hover(tabs, 1);
                            double under = contrast(tabs, 1);
                            paint(tabs, theme + "-tabs");
                            if (selected < 4.5 || under < 4.5) {
                                low.add(theme + " selected " + selected + " hover " + under);
                            }
                        }
                        UIManager.setLookAndFeel(before);
                    } catch (Exception e) {
                        throw new IllegalStateException(e);
                    }
                });
        assertEquals(List.of(), low);
    }

    /** Installs the look of ZAP, from the ZAP installation when it is there. */
    private static void flatLook() throws Exception {
        File jar = new File("/home/renico/ZAP_2.17.1/lib/flatlaf-3.8.jar");
        // The parent has no FlatLaf, so that the classes come from this file.
        ClassLoader loader =
                jar.isFile()
                        ? new URLClassLoader(
                                new URL[] {jar.toURI().toURL()},
                                ClassLoader.getPlatformClassLoader())
                        : DisabledButtonLookTest.class.getClassLoader();
        LookAndFeel look =
                (LookAndFeel)
                        loader.loadClass("com.formdev.flatlaf.FlatLightLaf")
                                .getDeclaredConstructor()
                                .newInstance();
        Thread thread = Thread.currentThread();
        ClassLoader before = thread.getContextClassLoader();
        thread.setContextClassLoader(loader);
        try {
            UIManager.setLookAndFeel(look);
        } finally {
            thread.setContextClassLoader(before);
        }
        UIManager.getLookAndFeelDefaults().put("ClassLoader", loader);
    }

    /**
     * Paints each grey button. Adds the text of a button that has a light block on the dark theme,
     * or a dark block on the light theme. Returns the number of grey buttons.
     */
    private static int check(Component c, boolean dark, List<String> wrong) {
        int found = 0;
        if (c instanceof AbstractButton b
                && !(c instanceof JCheckBox)
                && !(c instanceof JRadioButton)
                && b.getText() != null
                && !b.getText().isEmpty()
                && !b.isEnabled()) {
            b.setSize(b.getPreferredSize());
            BufferedImage image =
                    new BufferedImage(b.getWidth(), b.getHeight(), BufferedImage.TYPE_INT_RGB);
            Graphics2D g = image.createGraphics();
            b.paint(g);
            g.dispose();
            Color colour = new Color(image.getRGB(4, b.getHeight() / 2));
            int light = Math.max(colour.getRed(), Math.max(colour.getGreen(), colour.getBlue()));
            if (dark ? light > 128 : light < 160) {
                wrong.add((dark ? "dark " : "light ") + b.getText() + " " + light);
            }
            found++;
        }
        if (c instanceof Container container) {
            for (Component child : container.getComponents()) {
                found += check(child, dark, wrong);
            }
        }
        return found;
    }

    /** Writes an image of the panel, so that a person can look at it. */
    private static void paint(Component c, String name) {
        c.setSize(1200, 500);
        layout(c);
        layout(c);
        BufferedImage image = new BufferedImage(1200, 500, BufferedImage.TYPE_INT_RGB);
        Graphics2D g = image.createGraphics();
        c.printAll(g);
        g.dispose();
        try {
            new File("build/ui-look").mkdirs();
            ImageIO.write(image, "png", new File("build/ui-look/" + name + ".png"));
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    private static void layout(Component c) {
        c.doLayout();
        if (c instanceof Container container) {
            for (Component child : container.getComponents()) {
                layout(child);
            }
        }
    }
}
