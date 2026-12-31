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
package com.crimsonwall.crimsonwasm.analysis;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Finds the full extent of a PEM private key. The key body follows the header. It ends at the END
 * line, or at a fixed maximum when the END line is missing.
 */
public final class PrivateKeyBlock {

    /** The id of the built-in private key rule. */
    public static final String RULE_ID = "private-key";

    /** The largest number of characters after the header that belong to one key. */
    private static final int MAX_BODY = 8_000;

    private static final String BEGIN = "-----BEGIN";
    private static final String END = "-----END";
    private static final String DASHES = "-----";

    private static final Pattern HEADER =
            Pattern.compile("-----BEGIN[ A-Z0-9_-]{0,100}PRIVATE KEY(?: BLOCK)?-----");

    /** A part of a text. The end is not included. */
    public record Block(int start, int end) {}

    private PrivateKeyBlock() {}

    /** Returns the position after the END line, or the maximum position. */
    private static int bodyEnd(String text, int from) {
        int limit = Math.min(text.length(), from + MAX_BODY);
        int end = text.indexOf(END, from);
        if (end < 0 || end >= limit) {
            return limit;
        }
        int close = text.indexOf(DASHES, end + END.length());
        return close < 0 || close >= limit ? limit : close + DASHES.length();
    }

    /**
     * Finds each key body in a text. A block starts after the header, so the header stays visible.
     *
     * @param text the text
     * @return the blocks, can be empty
     */
    public static List<Block> bodies(String text) {
        List<Block> blocks = new ArrayList<>();
        if (!text.contains(BEGIN)) {
            return blocks;
        }
        Matcher m = HEADER.matcher(text);
        while (m.find()) {
            int end = bodyEnd(text, m.end());
            if (end > m.end()) {
                blocks.add(new Block(m.end(), end));
            }
        }
        return blocks;
    }

    /**
     * Returns the number of file bytes of the key that starts at the offset. The result covers the
     * header and the body. Returns the given length when no header starts at the offset.
     *
     * @param data the file bytes
     * @param offset the offset of the header
     * @param length the length of the finding
     * @return the byte length of the full key
     */
    public static int byteLength(byte[] data, long offset, int length) {
        if (data == null || offset < 0 || offset + BEGIN.length() * 2L > data.length) {
            return length;
        }
        int start = (int) offset;
        // UTF-16LE text has a zero after each character.
        int width = data[start + 1] == 0 ? 2 : 1;
        int size = Math.min(data.length - start, (MAX_BODY + 200) * width);
        String text =
                new String(
                        data,
                        start,
                        size,
                        width == 2 ? StandardCharsets.UTF_16LE : StandardCharsets.ISO_8859_1);
        Matcher m = HEADER.matcher(text);
        if (!m.lookingAt()) {
            return length;
        }
        return Math.max(length, bodyEnd(text, m.end()) * width);
    }
}
