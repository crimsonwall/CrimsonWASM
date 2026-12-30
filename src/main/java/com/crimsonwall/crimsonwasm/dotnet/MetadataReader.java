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
package com.crimsonwall.crimsonwasm.dotnet;

import com.crimsonwall.crimsonwasm.parser.ByteReader;
import com.crimsonwall.crimsonwasm.parser.Deadline;
import com.crimsonwall.crimsonwasm.parser.ParseException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Reads .NET metadata (ECMA-335 partition II). */
public final class MetadataReader {

    private static final int MAX_ITEMS = 100_000;
    private static final int MAX_REFERENCES = 10_000;

    /** One user string with the file offset of its UTF-16 bytes. */
    public record UserString(String value, int offset) {}

    /** One referenced assembly with the file offset of its table row. */
    public record Reference(String name, String version, int offset) {}

    /** The data that the reader found. */
    public static final class Metadata {
        // Text values are empty when unknown. Offsets are -1 when unknown.
        public String assemblyName = "";
        public String assemblyVersion = "";
        public String culture = "";
        public String targetFramework = "";
        public String runtimeVersion = "";
        public int assemblyOffset = -1;
        public int userStringStart = -1;
        public int userStringEnd = -1;
        public boolean complete;
        public final List<Reference> references = new ArrayList<>();
        public final List<UserString> userStrings = new ArrayList<>();
    }

    /** One metadata stream. */
    private record Range(int start, int size) {}

    // Column codes: 2, 4 = fixed size. S, G, B = heaps. 100+n = table n. 200+n = coded index n.
    private static final int S = -1;
    private static final int G = -2;
    private static final int B = -3;

    private static final int[][] CODED = {
        {2, 0x02, 0x01, 0x1B},
        {2, 0x04, 0x08, 0x17},
        {
            5, 0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B,
            0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B
        },
        {1, 0x04, 0x08},
        {2, 0x02, 0x06, 0x20},
        {3, 0x02, 0x01, 0x1A, 0x06, 0x1B},
        {1, 0x14, 0x17},
        {1, 0x06, 0x0A},
        {1, 0x04, 0x06},
        {3, 0x06, 0x0A},
        {2, 0x00, 0x1A, 0x23, 0x01}
    };

    private static final int[][] TABLES = {
        {2, S, G, G, G},
        {210, S, S},
        {4, S, S, 200, 104, 106},
        {104},
        {2, S, B},
        {106},
        {4, 2, 2, S, B, 108},
        {108},
        {2, 2, S},
        {102, 200},
        {205, S, B},
        {2, 201, B},
        {202, 209, B},
        {203, B},
        {2, 204, B},
        {2, 4, 102},
        {4, 104},
        {B},
        {102, 120},
        {120},
        {2, S, 200},
        {102, 123},
        {123},
        {2, S, B},
        {2, 106, 206},
        {102, 207, 207},
        {S},
        {B},
        {2, 208, S, 126},
        {4, 104},
        {4, 4},
        {4},
        {4, 2, 2, 2, 2, 4, B, S, S},
        {4},
        {4, 4, 4},
        {2, 2, 2, 2, 4, B, S, S, B}
    };

    private final byte[] data;
    private final CliImage image;
    private final Deadline deadline;
    private final Metadata result = new Metadata();
    private final long[] rows = new long[64];
    private final long[] tableOffset = new long[TABLES.length];
    private final int[] rowSize = new int[TABLES.length];

    private Range strings = new Range(0, 0);
    private Range blob = new Range(0, 0);
    private Range user = new Range(0, 0);
    private Range tables = new Range(0, 0);
    private int heapFlags;

    /** Makes a reader for one file. */
    private MetadataReader(byte[] data, CliImage image, Deadline deadline) {
        this.data = data;
        this.image = image;
        this.deadline = deadline;
    }

    /**
     * Reads the metadata. Keeps partial data when a later part is damaged.
     *
     * @param data the file bytes
     * @param image the address conversion
     * @param deadline the time budget
     * @param warnings receives the reason for a failure
     * @return the metadata, never null
     */
    public static Metadata read(
            byte[] data, CliImage image, Deadline deadline, List<String> warnings) {
        MetadataReader reader = new MetadataReader(data, image, deadline);
        try {
            reader.root();
            reader.userStrings();
            reader.tableStream();
            reader.result.complete = true;
        } catch (ParseException e) {
            warnings.add(".NET metadata: " + e.getMessage());
        }
        return reader.result;
    }

    /** Makes a reader at a file offset. */
    private ByteReader at(long offset) {
        if (offset < 0 || offset >= data.length) {
            throw new ParseException("address is outside the file", offset);
        }
        return new ByteReader(data, (int) offset, data.length);
    }

    /** Reads the CLI header and the stream list. */
    private void root() {
        ByteReader cli = at(image.cliHeaderOffset());
        cli.skip(8);
        long metadataRva = cli.le32();
        long root = image.rvaToOffset(metadataRva);
        ByteReader r = at(root);
        if (r.le32() != 0x424A5342L) {
            throw r.error("no metadata signature");
        }
        r.skip(8);
        long length = r.le32();
        int at = r.skip(length);
        result.runtimeVersion =
                new String(data, at, (int) Math.min(length, 64), StandardCharsets.UTF_8)
                        .split("\0", 2)[0];
        r.le16();
        int streams = r.le16();
        for (int i = 0; i < streams && i < 16; i++) {
            long offset = r.le32();
            long size = r.le32();
            StringBuilder name = new StringBuilder();
            while (name.length() < 32) {
                int c = r.u8();
                if (c == 0) {
                    break;
                }
                name.append((char) c);
            }
            // Names are padded to a multiple of 4 bytes, with at least one zero.
            r.skip((4 - (name.length() + 1) % 4) % 4);
            long start = root + offset;
            if (start < 0 || start > data.length || size > data.length - start) {
                throw r.error("metadata stream is outside the file");
            }
            Range range = new Range((int) start, (int) size);
            switch (name.toString()) {
                case "#Strings" -> strings = range;
                case "#Blob" -> blob = range;
                case "#US" -> user = range;
                case "#~", "#-" -> tables = range;
                default -> {
                    // The reader does not need other streams.
                }
            }
        }
    }

    /** Reads a compressed unsigned number. */
    private static long compressed(ByteReader r) {
        int first = r.u8();
        if ((first & 0x80) == 0) {
            return first;
        }
        if ((first & 0xC0) == 0x80) {
            return (long) (first & 0x3F) << 8 | r.u8();
        }
        if ((first & 0xE0) == 0xC0) {
            long a = r.u8();
            long b = r.u8();
            return (long) (first & 0x1F) << 24 | a << 16 | b << 8 | r.u8();
        }
        throw r.error("bad compressed number");
    }

    /** Reads the user string heap. */
    private void userStrings() {
        if (user.size() == 0) {
            return;
        }
        result.userStringStart = user.start();
        result.userStringEnd = user.start() + user.size();
        ByteReader r = new ByteReader(data, user.start(), user.start() + user.size());
        r.u8();
        while (r.remaining() > 0 && result.userStrings.size() < MAX_ITEMS && !deadline.expired()) {
            long length = compressed(r);
            int at = r.skip(length);
            if (length > 1) {
                // The last byte is a flag, not part of the text.
                int bytes = (int) (length - 1) & ~1;
                result.userStrings.add(
                        new UserString(
                                new String(data, at, bytes, StandardCharsets.UTF_16LE), at));
            }
        }
    }

    /** Gets the byte size of one column. */
    private int columnSize(int column) {
        if (column == 2 || column == 4) {
            return column;
        }
        if (column == S) {
            return (heapFlags & 1) != 0 ? 4 : 2;
        }
        if (column == G) {
            return (heapFlags & 2) != 0 ? 4 : 2;
        }
        if (column == B) {
            return (heapFlags & 4) != 0 ? 4 : 2;
        }
        if (column < 200) {
            return rows[column - 100] < 0x10000 ? 2 : 4;
        }
        int[] coded = CODED[column - 200];
        long max = 0;
        for (int i = 1; i < coded.length; i++) {
            max = Math.max(max, rows[coded[i]]);
        }
        return max < (1L << (16 - coded[0])) ? 2 : 4;
    }

    /** Finds the tables and reads the wanted rows. */
    private void tableStream() {
        if (tables.size() == 0) {
            throw new ParseException("no table stream", 0);
        }
        ByteReader r = new ByteReader(data, tables.start(), tables.start() + tables.size());
        r.skip(6);
        heapFlags = r.u8();
        r.u8();
        long valid = r.le64();
        r.skip(8);
        for (int i = 0; i < 64; i++) {
            if ((valid >>> i & 1) != 0) {
                rows[i] = r.le32();
                if (rows[i] > 0xFFFFFF) {
                    throw r.error("table row count is too large");
                }
            }
        }
        if ((heapFlags & 0x40) != 0) {
            r.le32();
        }
        long offset = r.position();
        for (int i = 0; i < TABLES.length; i++) {
            int size = 0;
            for (int column : TABLES[i]) {
                size += columnSize(column);
            }
            rowSize[i] = size;
            tableOffset[i] = offset;
            offset += size * rows[i];
        }
        assembly();
        references();
        targetFramework();
    }

    /** Reads the columns of one row. */
    private long[] row(int table, long index) {
        long start = tableOffset[table] + index * rowSize[table];
        if (start + rowSize[table] > tables.start() + (long) tables.size()) {
            throw new ParseException("table row is outside the stream", start);
        }
        ByteReader r = at(start);
        long[] values = new long[TABLES[table].length];
        for (int i = 0; i < values.length; i++) {
            values[i] = columnSize(TABLES[table][i]) == 2 ? r.le16() : r.le32();
        }
        return values;
    }

    /** Reads a name from the string heap. */
    private String string(long index) {
        if (index <= 0 || index >= strings.size()) {
            return "";
        }
        int start = strings.start() + (int) index;
        int limit = Math.min(strings.start() + strings.size(), start + 1024);
        int end = start;
        while (end < limit && data[end] != 0) {
            end++;
        }
        return new String(data, start, end - start, StandardCharsets.UTF_8);
    }

    /** Formats four version columns. */
    private static String version(long[] row, int first) {
        return row[first] + "." + row[first + 1] + "." + row[first + 2] + "." + row[first + 3];
    }

    /** Reads the Assembly table. */
    private void assembly() {
        if (rows[0x20] == 0) {
            return;
        }
        long[] row = row(0x20, 0);
        result.assemblyOffset = (int) tableOffset[0x20];
        result.assemblyVersion = version(row, 1);
        result.assemblyName = string(row[7]);
        String culture = string(row[8]);
        result.culture = culture.isEmpty() ? "neutral" : culture;
    }

    /** Reads the AssemblyRef table. */
    private void references() {
        for (long i = 0; i < rows[0x23] && i < MAX_REFERENCES && !deadline.expired(); i++) {
            long[] row = row(0x23, i);
            result.references.add(
                    new Reference(
                            string(row[6]),
                            version(row, 0),
                            (int) (tableOffset[0x23] + i * rowSize[0x23])));
        }
    }

    /** Reads the target framework attribute. */
    private void targetFramework() {
        for (long i = 0; i < rows[0x0C] && i < MAX_ITEMS && !deadline.expired(); i++) {
            long[] attribute = row(0x0C, i);
            // The parent must be assembly row 1 (tag 14). The type must be a MemberRef (tag 3).
            if (attribute[0] != (1L << 5 | 14) || (attribute[1] & 7) != 3) {
                continue;
            }
            long member = (attribute[1] >>> 3) - 1;
            if (member < 0 || member >= rows[0x0A]) {
                continue;
            }
            long parent = row(0x0A, member)[0];
            long type = (parent >>> 3) - 1;
            if ((parent & 7) != 1 || type < 0 || type >= rows[0x01]) {
                continue;
            }
            if (!"TargetFrameworkAttribute".equals(string(row(0x01, type)[1]))) {
                continue;
            }
            if (attribute[2] <= 0 || attribute[2] >= blob.size()) {
                return;
            }
            ByteReader r =
                    new ByteReader(
                            data, blob.start() + (int) attribute[2], blob.start() + blob.size());
            compressed(r);
            if (r.le16() != 1) {
                return;
            }
            long length = compressed(r);
            int at = r.skip(length);
            result.targetFramework =
                    new String(data, at, (int) Math.min(length, 256), StandardCharsets.UTF_8);
            return;
        }
    }
}
