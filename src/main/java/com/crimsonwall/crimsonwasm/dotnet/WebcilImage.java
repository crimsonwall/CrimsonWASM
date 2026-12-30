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
import com.crimsonwall.crimsonwasm.parser.WasmModule;
import java.util.ArrayList;
import java.util.List;

/** Reads a Webcil payload inside a WebAssembly wrapper. */
public final class WebcilImage implements CliImage {

    private static final int MAX_SECTIONS = 96;

    private final List<SectionMap.Section> sections = new ArrayList<>();
    private final long fileSize;
    private long cliRva;
    private int version;

    /** Makes an empty image. */
    private WebcilImage(long fileSize) {
        this.fileSize = fileSize;
    }

    /**
     * Returns true when data segment 1 starts with the Webcil magic.
     *
     * @param data the module bytes
     * @param module the parsed module
     * @return true for a Webcil wrapper
     */
    public static boolean isWebcil(byte[] data, WasmModule module) {
        if (module.dataSegments.size() < 2) {
            return false;
        }
        WasmModule.DataSegment s = module.dataSegments.get(1);
        return s.length() >= 4
                && data[s.offset()] == 'W'
                && data[s.offset() + 1] == 'b'
                && data[s.offset() + 2] == 'I'
                && data[s.offset() + 3] == 'L';
    }

    /**
     * Gets the wrapper version from the exported webcilVersion global.
     *
     * @param module the parsed module
     * @return the version, or -1 when the module does not tell
     */
    public static int wrapperVersion(WasmModule module) {
        return module.exports.stream()
                .filter(e -> "webcilVersion".equals(e.name()) && "global".equals(e.kind()))
                .map(e -> module.globalValues.get(e.index()))
                .filter(v -> v != null)
                .mapToInt(Long::intValue)
                .findFirst()
                .orElse(-1);
    }

    /**
     * Reads the payload. The caller must first check isWebcil.
     *
     * @param data the module bytes
     * @param module the parsed module
     * @return the image
     * @throws com.crimsonwall.crimsonwasm.parser.ParseException for a wrong size or version
     */
    public static WebcilImage read(byte[] data, WasmModule module) {
        WasmModule.DataSegment sizes = module.dataSegments.get(0);
        WasmModule.DataSegment payload = module.dataSegments.get(1);
        ByteReader size = new ByteReader(data, sizes.offset(), sizes.offset() + sizes.length());
        long declared = size.le32();
        if (declared > payload.length() || declared < 28) {
            throw size.error("Webcil payload size is wrong: " + declared);
        }
        int start = payload.offset();
        ByteReader r = new ByteReader(data, start, start + (int) declared);
        WebcilImage image = new WebcilImage(data.length);
        r.skip(4);
        int major = r.le16();
        int minor = r.le16();
        int wrapper = wrapperVersion(module);
        if (major != 0 || minor != 0 || wrapper > 0) {
            throw r.error("unsupported Webcil version " + major + "." + minor + " / " + wrapper);
        }
        image.version = Math.max(wrapper, 0);
        int count = r.le16();
        r.le16();
        image.cliRva = r.le32();
        r.skip(12);
        if (count > MAX_SECTIONS) {
            throw r.error("too many Webcil sections");
        }
        for (int i = 0; i < count; i++) {
            long virtualSize = r.le32();
            long address = r.le32();
            long rawSize = r.le32();
            long rawOffset = r.le32();
            image.sections.add(
                    new SectionMap.Section("", address, virtualSize, start + rawOffset, rawSize));
        }
        return image;
    }

    /**
     * Gets the version of the supported format.
     *
     * @return the version
     */
    public int version() {
        return version;
    }

    @Override
    public long cliHeaderOffset() {
        return cliRva == 0 ? -1 : rvaToOffset(cliRva);
    }

    @Override
    public long rvaToOffset(long rva) {
        return SectionMap.toOffset(sections, rva, fileSize);
    }
}
