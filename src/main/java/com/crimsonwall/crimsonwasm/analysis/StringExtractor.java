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

import com.crimsonwall.crimsonwasm.parser.Deadline;
import java.nio.charset.StandardCharsets;

/** Finds text in binary data. It reads ASCII, UTF-8 and UTF-16LE. */
public final class StringExtractor {

    /** The longest string. A longer run gives several strings that overlap. */
    static final int MAX_LENGTH = 16_384;

    private static final int OVERLAP = 512;

    /** Receives each string. */
    public interface Sink {
        /**
         * Takes one string.
         *
         * @param value the text
         * @param offset the file offset
         * @param encoding ascii, utf8 or utf16le
         */
        void string(String value, int offset, String encoding);
    }

    /** This class has static methods only. */
    private StringExtractor() {}

    /** Returns the byte length of one printable UTF-8 character, or 0. */
    private static int charLength(byte[] d, int i, int end) {
        int b = d[i] & 0xFF;
        if (b < 0x80) {
            return b >= 0x20 && b < 0x7F || b == '\t' ? 1 : 0;
        }
        int length;
        int min;
        int code;
        if (b >= 0xC2 && b <= 0xDF) {
            length = 2;
            min = 0xA0;
            code = b & 0x1F;
        } else if (b >= 0xE0 && b <= 0xEF) {
            length = 3;
            min = 0x800;
            code = b & 0x0F;
        } else if (b >= 0xF0 && b <= 0xF4) {
            length = 4;
            min = 0x10000;
            code = b & 0x07;
        } else {
            return 0;
        }
        if (i + length > end) {
            return 0;
        }
        for (int k = 1; k < length; k++) {
            int c = d[i + k] & 0xFF;
            if ((c & 0xC0) != 0x80) {
                return 0;
            }
            code = code << 6 | c & 0x3F;
        }
        boolean valid = code >= min && code <= 0x10FFFF && (code < 0xD800 || code > 0xDFFF);
        return valid ? length : 0;
    }

    /**
     * Finds ASCII and UTF-8 strings.
     *
     * @param data the file bytes
     * @param start the first offset
     * @param end the offset after the last byte
     * @param minLength the smallest number of characters
     * @param deadline the time budget
     * @param sink the receiver
     */
    public static void utf8(
            byte[] data, int start, int end, int minLength, Deadline deadline, Sink sink) {
        int i = start;
        while (i < end && !deadline.expired()) {
            int from = i;
            int chars = 0;
            boolean multi = false;
            int length;
            while (i < end && chars < MAX_LENGTH && (length = charLength(data, i, end)) > 0) {
                i += length;
                chars++;
                multi |= length > 1;
            }
            if (chars >= Math.max(1, minLength)) {
                sink.string(
                        new String(data, from, i - from, StandardCharsets.UTF_8),
                        from,
                        multi ? "utf8" : "ascii");
            }
            if (chars == MAX_LENGTH && i < end) {
                i -= OVERLAP;
                while ((data[i] & 0xC0) == 0x80) {
                    i--;
                }
            } else if (i == from) {
                i++;
            }
        }
    }

    /**
     * Finds UTF-16LE strings with characters from the ASCII and Latin-1 ranges.
     *
     * @param data the file bytes
     * @param start the first offset
     * @param end the offset after the last byte
     * @param minLength the smallest number of characters
     * @param deadline the time budget
     * @param sink the receiver
     */
    public static void utf16(
            byte[] data, int start, int end, int minLength, Deadline deadline, Sink sink) {
        int i = start;
        int checks = 0;
        while (i + 1 < end) {
            if ((checks++ & 0xFFFF) == 0 && deadline.expired()) {
                return;
            }
            int from = i;
            StringBuilder sb = null;
            while (i + 1 < end && data[i + 1] == 0 && (sb == null || sb.length() < MAX_LENGTH)) {
                int c = data[i] & 0xFF;
                if (!(c >= 0x20 && c < 0x7F || c >= 0xA0 || c == '\t')) {
                    break;
                }
                if (sb == null) {
                    sb = new StringBuilder();
                }
                sb.append((char) c);
                i += 2;
            }
            if (sb != null && sb.length() >= Math.max(1, minLength)) {
                sink.string(sb.toString(), from, "utf16le");
            }
            if (sb != null && sb.length() == MAX_LENGTH) {
                i -= OVERLAP * 2;
            } else if (i == from) {
                i++;
            }
        }
    }
}
