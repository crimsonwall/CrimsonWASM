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
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

/** Reads the headers of a Windows PE file. */
public final class PeImage implements CliImage {

    private static final int DLL_FLAG = 0x2000;
    private static final int CLI_DIRECTORY = 14;
    private static final int MAX_SECTIONS = 96;

    private final List<SectionMap.Section> sections = new ArrayList<>();
    private final long fileSize;
    private boolean dll;
    private long cliRva;
    private long cliSize;

    /** Makes an empty image. */
    private PeImage(long fileSize) {
        this.fileSize = fileSize;
    }

    /**
     * Reads the PE headers.
     *
     * @param data the file bytes
     * @return the image
     * @throws com.crimsonwall.crimsonwasm.parser.ParseException for damaged headers
     */
    public static PeImage read(byte[] data) {
        PeImage image = new PeImage(data.length);
        ByteReader r = new ByteReader(data, 0, data.length);
        if (r.le16() != 0x5A4D) {
            throw r.error("not a PE file");
        }
        r.skip(0x3C - 2);
        long peOffset = r.le32();
        ByteReader pe = new ByteReader(data, 0, data.length);
        pe.skip(peOffset);
        if (pe.le32() != 0x4550) {
            throw pe.error("no PE signature");
        }
        pe.le16();
        int count = pe.le16();
        pe.skip(12);
        int optionalSize = pe.le16();
        image.dll = (pe.le16() & DLL_FLAG) != 0;
        int optionalStart = pe.skip(optionalSize);
        ByteReader optional = new ByteReader(data, optionalStart, optionalStart + optionalSize);
        int magic = optional.le16();
        if (magic != 0x10B && magic != 0x20B) {
            throw optional.error("unknown optional header");
        }
        optional.skip((magic == 0x10B ? 92 : 108) - 2);
        long directories = optional.le32();
        if (directories > CLI_DIRECTORY) {
            optional.skip(CLI_DIRECTORY * 8);
            image.cliRva = optional.le32();
            image.cliSize = optional.le32();
        }
        if (count > MAX_SECTIONS) {
            throw pe.error("too many PE sections");
        }
        for (int i = 0; i < count; i++) {
            int at = pe.skip(8);
            String name = new String(data, at, 8, StandardCharsets.US_ASCII).replace("\0", "");
            long virtualSize = pe.le32();
            long address = pe.le32();
            long rawSize = pe.le32();
            long rawOffset = pe.le32();
            pe.skip(16);
            image.sections.add(
                    new SectionMap.Section(name, address, virtualSize, rawOffset, rawSize));
        }
        return image;
    }

    /**
     * Returns true for a .NET DLL: the DLL flag and the CLI directory are both set.
     *
     * @return true to accept the file
     */
    public boolean isDotNetDll() {
        return dll && cliRva != 0 && cliSize != 0;
    }

    /**
     * Finds the PE section that holds a file offset.
     *
     * @param offset the file offset
     * @return the section name, or "header"
     */
    public String sectionAt(long offset) {
        for (SectionMap.Section s : sections) {
            if (offset >= s.rawOffset() && offset < s.rawOffset() + s.rawSize()) {
                return s.name();
            }
        }
        return "header";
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
