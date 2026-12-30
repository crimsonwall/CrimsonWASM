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

import java.nio.charset.StandardCharsets;

/** The logic of the hex view. It has no Swing code, so tests can use it. */
public final class HexSupport {

    private HexSupport() {}

    /**
     * Turns a search text into bytes. A text with the prefix {@code hex:} or a list of hex pairs
     * with spaces gives raw bytes. All other text gives UTF-8 bytes.
     *
     * @return the bytes, or an empty array when the text is not valid
     */
    public static byte[] needle(String query) {
        if (query == null || query.isEmpty()) {
            return new byte[0];
        }
        boolean hex = query.startsWith("hex:");
        if (hex || query.matches("([0-9a-fA-F]{2} )+[0-9a-fA-F]{2}")) {
            String digits = (hex ? query.substring(4) : query).replace(" ", "");
            if (digits.length() % 2 != 0 || !digits.matches("[0-9a-fA-F]*")) {
                return new byte[0];
            }
            byte[] result = new byte[digits.length() / 2];
            for (int i = 0; i < result.length; i++) {
                result[i] = (byte) Integer.parseInt(digits.substring(2 * i, 2 * i + 2), 16);
            }
            return result;
        }
        return query.getBytes(StandardCharsets.UTF_8);
    }

    /**
     * Finds bytes from a start position. The search wraps to the start of the data one time.
     *
     * @return the offset, or -1
     */
    public static int find(byte[] data, byte[] needle, int from) {
        if (needle.length == 0 || needle.length > data.length) {
            return -1;
        }
        int last = data.length - needle.length;
        int start = from < 0 || from > last ? 0 : from;
        for (int n = 0; n <= last; n++) {
            int at = start + n <= last ? start + n : start + n - last - 1;
            int i = 0;
            while (i < needle.length && data[at + i] == needle[i]) {
                i++;
            }
            if (i == needle.length) {
                return at;
            }
        }
        return -1;
    }

    /** Parses an offset in decimal, or in hex with the prefix 0x. Returns -1 for bad text. */
    public static long parseOffset(String text) {
        try {
            String t = text.trim();
            long value =
                    t.startsWith("0x") || t.startsWith("0X")
                            ? Long.parseLong(t.substring(2), 16)
                            : Long.parseLong(t);
            return value < 0 ? -1 : value;
        } catch (NumberFormatException e) {
            return -1;
        }
    }

    /** Returns bytes as hex pairs. */
    public static String asHex(byte[] data, int start, int length) {
        StringBuilder sb = new StringBuilder(length * 3);
        for (int i = start; i < start + length; i++) {
            if (i > start) {
                sb.append(' ');
            }
            sb.append(Character.forDigit((data[i] >> 4) & 0xF, 16));
            sb.append(Character.forDigit(data[i] & 0xF, 16));
        }
        return sb.toString();
    }

    /** Returns bytes as a C array. */
    public static String asCArray(byte[] data, int start, int length) {
        StringBuilder sb = new StringBuilder("unsigned char data[] = {");
        for (int i = 0; i < length; i++) {
            sb.append(i % 12 == 0 ? "\n    " : " ");
            sb.append(String.format("0x%02x,", data[start + i] & 0xFF));
        }
        return sb.append("\n};\n").toString();
    }
}
