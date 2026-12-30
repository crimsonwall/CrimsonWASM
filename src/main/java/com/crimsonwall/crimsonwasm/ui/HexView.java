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

import com.crimsonwall.crimsonwasm.model.WasmSection;
import java.awt.Dimension;
import java.awt.Font;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.List;
import javax.swing.JComponent;
import javax.swing.Scrollable;

/**
 * A read only hex view. It paints the visible rows only, so large modules scroll smoothly. It makes
 * no object for each byte.
 */
@SuppressWarnings("serial")
public class HexView extends JComponent implements Scrollable {

    static final int BYTES_PER_ROW = 16;
    private static final int PAD = 6;

    private byte[] data = new byte[0];
    private List<WasmSection> sections = List.of();
    private WasmTheme theme = WasmTheme.DARK;
    private int selectionStart = -1;
    private int selectionEnd = -1;
    private int anchor = -1;

    public HexView() {
        setFont(new Font(Font.MONOSPACED, Font.PLAIN, 12));
        setOpaque(true);
        MouseAdapter mouse =
                new MouseAdapter() {
                    @Override
                    public void mousePressed(MouseEvent e) {
                        anchor = offsetAt(e.getPoint());
                        select(anchor, anchor < 0 ? 0 : 1);
                    }

                    @Override
                    public void mouseDragged(MouseEvent e) {
                        int at = offsetAt(e.getPoint());
                        if (anchor >= 0 && at >= 0) {
                            select(Math.min(anchor, at), Math.abs(at - anchor) + 1);
                        }
                    }
                };
        addMouseListener(mouse);
        addMouseMotionListener(mouse);
    }

    public void setData(byte[] bytes, List<WasmSection> list) {
        data = bytes == null ? new byte[0] : bytes;
        sections = list == null ? List.of() : list;
        selectionStart = -1;
        selectionEnd = -1;
        anchor = -1;
        revalidate();
        repaint();
    }

    public byte[] data() {
        return data;
    }

    public void setTheme(WasmTheme value) {
        theme = value;
        repaint();
    }

    /** Selects a byte range. A negative offset removes the selection. */
    public void select(int offset, int length) {
        if (offset < 0 || offset >= data.length || length <= 0) {
            selectionStart = -1;
            selectionEnd = -1;
        } else {
            selectionStart = offset;
            selectionEnd = (int) Math.min(data.length, (long) offset + length);
        }
        repaint();
    }

    /** Selects a byte range and scrolls to it. */
    public void show(long offset, int length) {
        if (offset < 0 || offset >= data.length) {
            return;
        }
        select((int) offset, Math.max(1, length));
        int row = (int) offset / BYTES_PER_ROW;
        scrollRectToVisible(new Rectangle(0, row * rowHeight(), 1, 5 * rowHeight()));
    }

    public int selectionStart() {
        return selectionStart;
    }

    public int selectionLength() {
        return selectionStart < 0 ? 0 : selectionEnd - selectionStart;
    }

    private int rowHeight() {
        return getFontMetrics(getFont()).getHeight();
    }

    private int charWidth() {
        return getFontMetrics(getFont()).charWidth('0');
    }

    private int rows() {
        return (int) ((data.length + (long) BYTES_PER_ROW - 1) / BYTES_PER_ROW);
    }

    private int hexX(int column) {
        return PAD + charWidth() * (10 + column * 3 + (column >= 8 ? 1 : 0));
    }

    private int asciiX(int column) {
        return PAD + charWidth() * (10 + BYTES_PER_ROW * 3 + 2 + column);
    }

    private int offsetAt(Point p) {
        int row = p.y / Math.max(1, rowHeight());
        int column = -1;
        for (int i = 0; i < BYTES_PER_ROW; i++) {
            if ((p.x >= hexX(i) && p.x < hexX(i) + charWidth() * 3)
                    || (p.x >= asciiX(i) && p.x < asciiX(i) + charWidth())) {
                column = i;
                break;
            }
        }
        long offset = (long) row * BYTES_PER_ROW + column;
        return column < 0 || offset >= data.length ? -1 : (int) offset;
    }

    private int sectionIdAt(int offset) {
        for (WasmSection s : sections) {
            if (offset >= s.offset() && offset < s.offset() + s.size()) {
                return s.id();
            }
        }
        // Bytes outside all sections belong to the header.
        return sections.isEmpty() ? -1 : 0;
    }

    @Override
    protected void paintComponent(Graphics g) {
        Rectangle clip = g.getClipBounds();
        g.setColor(theme.background);
        g.fillRect(clip.x, clip.y, clip.width, clip.height);
        g.setFont(getFont());
        FontMetrics fm = g.getFontMetrics();
        int height = fm.getHeight();
        int first = Math.max(0, clip.y / height);
        int last = Math.min(rows() - 1, (clip.y + clip.height) / height);
        int cw = fm.charWidth('0');
        for (int row = first; row <= last; row++) {
            int base = row * BYTES_PER_ROW;
            int top = row * height;
            int y = top + fm.getAscent();
            g.setColor(theme.statusText);
            g.drawString(String.format("%08x", base), PAD, y);
            for (int i = 0; i < BYTES_PER_ROW && base + i < data.length; i++) {
                int at = base + i;
                if (at >= selectionStart && at < selectionEnd) {
                    g.setColor(theme.selection);
                    g.fillRect(hexX(i), top, cw * 2, height);
                    g.fillRect(asciiX(i), top, cw, height);
                }
                int b = data[at] & 0xFF;
                g.setColor(
                        b == 0
                                ? theme.color(WasmTheme.Role.OFFSET)
                                : theme.section(sectionIdAt(at)));
                g.drawString(
                        new String(
                                new char[] {
                                    Character.forDigit(b >> 4, 16), Character.forDigit(b & 0xF, 16)
                                }),
                        hexX(i),
                        y);
                g.drawString(
                        String.valueOf(b >= 32 && b < 127 ? (char) b : '.'), asciiX(i), y);
            }
        }
    }

    @Override
    public Dimension getPreferredSize() {
        long height = (long) rows() * rowHeight();
        return new Dimension(
                asciiX(BYTES_PER_ROW) + PAD, (int) Math.min(Integer.MAX_VALUE, height));
    }

    @Override
    public Dimension getPreferredScrollableViewportSize() {
        return getPreferredSize();
    }

    @Override
    public int getScrollableUnitIncrement(Rectangle visible, int orientation, int direction) {
        return orientation == javax.swing.SwingConstants.VERTICAL ? rowHeight() : charWidth();
    }

    @Override
    public int getScrollableBlockIncrement(Rectangle visible, int orientation, int direction) {
        return orientation == javax.swing.SwingConstants.VERTICAL
                ? Math.max(rowHeight(), visible.height - rowHeight())
                : visible.width;
    }

    @Override
    public boolean getScrollableTracksViewportWidth() {
        return false;
    }

    @Override
    public boolean getScrollableTracksViewportHeight() {
        return false;
    }
}
