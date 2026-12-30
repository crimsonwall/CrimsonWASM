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

import java.util.List;

/** Shared address conversion for PE and Webcil section tables. */
final class SectionMap {

    /** One section. The raw offset is a file offset. */
    record Section(String name, long address, long size, long rawOffset, long rawSize) {}

    /** This class has static methods only. */
    private SectionMap() {}

    /** Converts a relative address to a file offset. */
    static long toOffset(List<Section> sections, long rva, long fileSize) {
        for (Section s : sections) {
            long delta = rva - s.address();
            if (delta >= 0 && delta < s.rawSize()) {
                long offset = s.rawOffset() + delta;
                return offset >= 0 && offset < fileSize ? offset : -1;
            }
        }
        return -1;
    }
}
