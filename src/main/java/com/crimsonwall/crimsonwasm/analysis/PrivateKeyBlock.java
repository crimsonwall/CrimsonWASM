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
 * line. Without an END line, it ends after the last line that looks like key data.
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

    /** A header line in a key, such as "Proc-Type: 4,ENCRYPTED". */
    private static final Pattern PEM_LINE =
            Pattern.compile("[A-Za-z][A-Za-z-]{0,39}: [^\\r\\n\\x00\\\\]{0,200}+");

    /** A Base64 run that is long enough to be a key line. */
    private static final Pattern LINE = Pattern.compile("[A-Za-z0-9+/]{16,}+={0,2}+");

    /** A Base64 run of this length or more is a full key line. */
    private static final int FULL_LINE = 16;

    /** A part of a text. The end is not included. */
    public record Block(int start, int end) {}

    private PrivateKeyBlock() {}

    /**
     * Returns the position after the END line. Without an END line, it returns the position after
     * the last line that looks like key data. A header without key data then hides nothing.
     */
    static int bodyEnd(String text, int from) {
        int limit = Math.min(text.length(), from + MAX_BODY);
        int end = text.indexOf(END, from);
        if (end >= 0 && end < limit) {
            int close = text.indexOf(DASHES, end + END.length());
            return close < 0 || close >= limit ? limit : close + DASHES.length();
        }
        return dataEnd(text, from, limit);
    }

    /** Reads key lines that have no END line. Stops at the first line that is not key data. */
    private static int dataEnd(String text, int from, int limit) {
        int last = from;
        boolean full = false;
        int at = from;
        while (at < limit) {
            int skipped = separator(text, at, limit);
            if (skipped > at) {
                at = skipped;
                continue;
            }
            Matcher header = PEM_LINE.matcher(text).region(at, limit);
            if (header.lookingAt()) {
                at = header.end();
                continue;
            }
            int stop = at;
            boolean mixed = false;
            while (stop < limit) {
                char c = text.charAt(stop);
                if (base64(c)) {
                    mixed |= c >= '0' && c <= '9' || c == '+' || c == '/' || c == '=';
                    stop++;
                } else if (c == '\\' && stop + 1 < limit && text.charAt(stop + 1) == '/') {
                    // JSON text writes a slash as two characters.
                    stop += 2;
                } else {
                    break;
                }
            }
            int length = stop - at;
            if (length >= FULL_LINE) {
                full = true;
            } else if (length == 0 || !(mixed || stop == limit || full && length % 4 == 0)) {
                break;
            }
            last = stop;
            if (length < FULL_LINE) {
                // A short line is the last line of a key.
                break;
            }
            at = stop;
        }
        return last;
    }

    /** Returns the position after one separator between key lines, or the same position. */
    private static int separator(String text, int at, int limit) {
        char c = text.charAt(at);
        if (Character.isWhitespace(c) || c == '\0' || c == '"' || c == '\'' || c == ',') {
            return at + 1;
        }
        // Source code joins two string parts with a plus sign.
        if (c == '+' && at + 1 < limit && " \"'\r\n".indexOf(text.charAt(at + 1)) >= 0) {
            return at + 1;
        }
        if (c == '\\') {
            boolean escape = at + 1 < limit && "nrt".indexOf(text.charAt(at + 1)) >= 0;
            return at + (escape ? 2 : 1);
        }
        return at;
    }

    /** Tells if a character can be part of a Base64 line. */
    private static boolean base64(char c) {
        return c >= 'A' && c <= 'Z'
                || c >= 'a' && c <= 'z'
                || c >= '0' && c <= '9'
                || c == '+'
                || c == '/'
                || c == '=';
    }

    /** A byte range of one key in a file. The end is not included. */
    public record FileRange(long start, long end) {}

    /**
     * Finds each private key in the file bytes. It reads ASCII and UTF-16LE text. It does not use
     * the findings, so it finds every key.
     *
     * @param data the file bytes
     * @return the byte ranges of the header and body of each key
     */
    public static List<FileRange> fileRanges(byte[] data) {
        List<FileRange> ranges = new ArrayList<>();
        if (data == null) {
            return ranges;
        }
        String bytes = new String(data, StandardCharsets.ISO_8859_1);
        for (String begin : List.of(BEGIN, wide(BEGIN))) {
            for (int at = bytes.indexOf(begin); at >= 0; at = bytes.indexOf(begin, at + 1)) {
                int length = byteLength(data, at, 0);
                if (length > 0) {
                    ranges.add(new FileRange(at, at + (long) length));
                }
            }
        }
        return ranges;
    }

    /** Returns the UTF-16LE bytes of a text as one character for each byte. */
    private static String wide(String text) {
        return new String(text.getBytes(StandardCharsets.UTF_16LE), StandardCharsets.ISO_8859_1);
    }

    /**
     * Returns the Base64 lines of one key in the file. A copy of a line at another place is also
     * secret.
     *
     * @param data the file bytes
     * @param range the range of the key
     * @return the lines of 16 characters or more
     */
    public static List<String> bodyLines(byte[] data, FileRange range) {
        int start = (int) range.start();
        int size = (int) Math.min(data.length, range.end()) - start;
        boolean wide = size > 1 && data[start + 1] == 0;
        String text =
                new String(
                        data,
                        start,
                        size,
                        wide ? StandardCharsets.UTF_16LE : StandardCharsets.ISO_8859_1);
        List<String> lines = new ArrayList<>();
        Matcher header = HEADER.matcher(text);
        if (header.lookingAt()) {
            Matcher line = LINE.matcher(text).region(header.end(), text.length());
            while (line.find()) {
                lines.add(line.group());
            }
        }
        return lines;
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
