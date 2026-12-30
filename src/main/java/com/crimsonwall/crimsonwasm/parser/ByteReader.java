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
package com.crimsonwall.crimsonwasm.parser;

import java.nio.charset.StandardCharsets;

/** A bounded reader over part of a byte array. Each read checks the limit first. */
public final class ByteReader {

    private final byte[] data;
    private final int end;
    private int pos;

    /**
     * Makes a reader for a range.
     *
     * @param data the file bytes
     * @param start the first offset
     * @param end the offset after the last byte
     */
    public ByteReader(byte[] data, int start, int end) {
        this.data = data;
        this.end = Math.max(0, Math.min(end, data.length));
        this.pos = Math.max(0, Math.min(start, this.end));
    }

    /**
     * Gets the current file offset.
     *
     * @return the offset
     */
    public int position() {
        return pos;
    }

    /**
     * Gets the number of bytes that remain.
     *
     * @return the count
     */
    public int remaining() {
        return end - pos;
    }

    /**
     * Makes an error at the current offset.
     *
     * @param message the reason
     * @return the error
     */
    public ParseException error(String message) {
        return new ParseException(message, pos);
    }

    /**
     * Reads one byte.
     *
     * @return the value from 0 to 255
     */
    public int u8() {
        if (pos >= end) {
            throw error("unexpected end of data");
        }
        return data[pos++] & 0xFF;
    }

    /**
     * Looks at the next byte and does not move.
     *
     * @return the value from 0 to 255
     */
    public int peek() {
        if (pos >= end) {
            throw error("unexpected end of data");
        }
        return data[pos] & 0xFF;
    }

    /**
     * Moves forward.
     *
     * @param count the number of bytes
     * @return the offset before the move
     */
    public int skip(long count) {
        if (count < 0 || count > remaining()) {
            throw error("length is larger than the data");
        }
        int old = pos;
        pos += (int) count;
        return old;
    }

    /**
     * Reads a little-endian unsigned 16-bit number.
     *
     * @return the value
     */
    public int le16() {
        int low = u8();
        return low | (u8() << 8);
    }

    /**
     * Reads a little-endian unsigned 32-bit number.
     *
     * @return the value
     */
    public long le32() {
        long low = le16();
        return low | ((long) le16() << 16);
    }

    /**
     * Reads a little-endian 64-bit number.
     *
     * @return the value
     */
    public long le64() {
        long low = le32();
        return low | (le32() << 32);
    }

    /**
     * Reads an unsigned LEB128 number of 32 bits.
     *
     * @return the value
     */
    public long u32() {
        long value = unsigned(32);
        return value & 0xFFFFFFFFL;
    }

    /**
     * Reads an unsigned LEB128 number of 64 bits.
     *
     * @return the raw bits
     */
    public long u64() {
        return unsigned(64);
    }

    /** Reads an unsigned LEB128 number. */
    private long unsigned(int bits) {
        long result = 0;
        for (int shift = 0; shift < bits; shift += 7) {
            int b = u8();
            // The last byte must not have bits above the number size.
            if (shift + 7 > bits && (b >>> (bits - shift)) != 0) {
                throw error("LEB128 number is too long");
            }
            result |= (long) (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                return result;
            }
        }
        throw error("LEB128 number is too long");
    }

    /**
     * Reads a signed LEB128 number.
     *
     * @param bits the number size, from 8 to 64
     * @return the value
     */
    public long signed(int bits) {
        long result = 0;
        int shift = 0;
        int b;
        do {
            if (shift >= bits) {
                throw error("LEB128 number is too long");
            }
            b = u8();
            result |= (long) (b & 0x7F) << shift;
            shift += 7;
        } while ((b & 0x80) != 0);
        if (shift < 64 && (b & 0x40) != 0) {
            result |= -1L << shift;
        }
        return result;
    }

    /**
     * Reads an item count. Each item needs at least one byte.
     *
     * @param max the largest permitted count
     * @return the count
     */
    public int count(int max) {
        long n = u32();
        if (n > remaining() || n > max) {
            throw error("item count is too large: " + n);
        }
        return (int) n;
    }

    /**
     * Reads a name with a length prefix.
     *
     * @return the text
     */
    public String name() {
        long len = u32();
        int start = skip(len);
        return new String(data, start, (int) len, StandardCharsets.UTF_8);
    }
}
