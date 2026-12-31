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
import com.crimsonwall.crimsonwasm.parser.WasmModule;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.TreeMap;

/**
 * Reads Go build information. The Go linker can split zero runs into separate data segments.
 * Therefore this reader uses linear memory addresses.
 */
final class GoBuildInfo {

    private static final byte[] MAGIC =
            "\u00ff Go buildinf:".getBytes(StandardCharsets.ISO_8859_1);
    private static final int MAX_MODULE_INFO = 256 * 1024;

    private final byte[] data;
    private final TreeMap<Long, WasmModule.DataSegment> memory = new TreeMap<>();

    /** Makes a reader for one module. */
    private GoBuildInfo(byte[] data) {
        this.data = data;
    }

    /** Reads one byte from linear memory. A gap reads as zero. */
    private int read(long address) {
        var entry = memory.floorEntry(address);
        if (entry == null) {
            return 0;
        }
        long delta = address - entry.getKey();
        WasmModule.DataSegment s = entry.getValue();
        return delta < s.length() ? data[s.offset() + (int) delta] & 0xFF : 0;
    }

    /** Reads one length-prefixed text. Moves the address. */
    private byte[] text(long[] address, int max) {
        long length = 0;
        for (int shift = 0; shift < 35; shift += 7) {
            int b = read(address[0]++);
            length |= (long) (b & 0x7F) << shift;
            if ((b & 0x80) == 0) {
                break;
            }
        }
        if (length <= 0 || length > max) {
            return new byte[0];
        }
        byte[] out = new byte[(int) length];
        for (int i = 0; i < out.length; i++) {
            out[i] = (byte) read(address[0]++);
        }
        return out;
    }

    /** Finds the build information marker. */
    private static int find(byte[] data, int from, int to) {
        outer:
        for (int i = from; i <= to - MAGIC.length; i++) {
            for (int k = 0; k < MAGIC.length; k++) {
                if (data[i + k] != MAGIC[k]) {
                    continue outer;
                }
            }
            return i;
        }
        return -1;
    }

    /**
     * Adds the Go version and the module list.
     *
     * @return true when the module has Go build information
     */
    static boolean detect(
            byte[] data, List<WasmModule.DataSegment> segments, VersionDetector out, Deadline d) {
        GoBuildInfo info = new GoBuildInfo(data);
        for (WasmModule.DataSegment s : segments) {
            if (s.address() >= 0) {
                info.memory.put(s.address(), s);
            }
        }
        for (WasmModule.DataSegment s : segments) {
            if (d.expired()) {
                return false;
            }
            int at = find(data, s.offset(), s.offset() + s.length());
            if (at >= 0) {
                info.parse(s, at, out);
                return true;
            }
        }
        return false;
    }

    /**
     * Gets the version source of one line. The "mod" line names the application. A "=>" line shows
     * that the build replaced the dependency before it.
     */
    private static String source(String kind, String[] lines, int index) {
        if ("mod".equals(kind)) {
            return VersionDetector.GO_MAIN;
        }
        boolean replaced = index + 1 < lines.length && lines[index + 1].startsWith("=>");
        return replaced ? VersionDetector.GO_REPLACED : VersionDetector.GO_DEPENDENCY;
    }

    /** Reads the version and the module list. */
    private void parse(WasmModule.DataSegment segment, int at, VersionDetector out) {
        int inSegment = at - segment.offset();
        long base;
        if (segment.address() >= 0) {
            base = segment.address() + inSegment;
        } else {
            // A passive segment has no address. Read it as one block.
            memory.clear();
            memory.put(0L, segment);
            base = inSegment;
        }
        // Flag bit 1 tells that the text follows the 32-byte header.
        if ((read(base + 15) & 2) == 0) {
            return;
        }
        long[] address = {base + 32};
        String version = new String(text(address, 100), StandardCharsets.UTF_8);
        if (version.startsWith("go")) {
            out.add("Go", version.substring(2), "go build info", "high", at);
        }
        byte[] modules = text(address, MAX_MODULE_INFO);
        // A 16-byte marker is at each end of the module list.
        if (modules.length <= 32) {
            return;
        }
        String list = new String(modules, 16, modules.length - 32, StandardCharsets.UTF_8);
        String[] lines = list.split("\n");
        for (int i = 0; i < lines.length; i++) {
            String[] parts = lines[i].split("\t");
            if (parts.length >= 3 && ("dep".equals(parts[0]) || "mod".equals(parts[0]))) {
                out.add(parts[1], parts[2], source(parts[0], lines, i), "high", at);
            }
        }
    }
}
