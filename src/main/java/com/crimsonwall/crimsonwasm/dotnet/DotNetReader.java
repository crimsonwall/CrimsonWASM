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

import com.crimsonwall.crimsonwasm.model.DotNetInfo;
import com.crimsonwall.crimsonwasm.parser.ByteReader;
import com.crimsonwall.crimsonwasm.parser.Deadline;
import com.crimsonwall.crimsonwasm.parser.ParseException;
import com.crimsonwall.crimsonwasm.parser.WasmModule;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/** Reads .NET data from a Webcil module or a PE file. */
public final class DotNetReader {

    /** A part of the file that holds text. */
    public record Region(String name, int start, int end) {}

    /** The .NET data with the offsets that the analysis needs. */
    public record Result(
            DotNetInfo info,
            List<MetadataReader.UserString> userStrings,
            List<MetadataReader.Reference> references,
            int assemblyOffset,
            int userStart,
            int userEnd,
            List<Region> regions) {}

    /** This class has static methods only. */
    private DotNetReader() {}

    /** Makes the data for an unsupported module. */
    private static Result invalid(int version, List<Region> regions) {
        DotNetInfo info =
                new DotNetInfo(false, version, "", "", "", "", List.of(), List.of());
        return new Result(info, List.of(), List.of(), -1, -1, -1, regions);
    }

    /** Reads the metadata and converts it to the model. */
    private static Result metadata(
            byte[] data,
            CliImage image,
            int version,
            List<Region> regions,
            Deadline deadline,
            List<String> warnings) {
        MetadataReader.Metadata m = MetadataReader.read(data, image, deadline, warnings);
        DotNetInfo info =
                new DotNetInfo(
                        m.complete,
                        version,
                        m.assemblyName,
                        m.assemblyVersion,
                        m.culture,
                        m.targetFramework,
                        m.references.stream().map(r -> r.name() + " " + r.version()).toList(),
                        m.userStrings.stream().map(MetadataReader.UserString::value).toList());
        return new Result(
                info,
                m.userStrings,
                m.references,
                m.assemblyOffset,
                m.userStringStart,
                m.userStringEnd,
                regions);
    }

    /**
     * Reads a .NET DLL.
     *
     * @param data the file bytes
     * @param deadline the time budget
     * @param warnings receives the reason when the file is not accepted
     * @return the data, or null when the file is not a .NET DLL
     */
    public static Result pe(byte[] data, Deadline deadline, List<String> warnings) {
        PeImage image;
        try {
            image = PeImage.read(data);
        } catch (ParseException e) {
            warnings.add("not a .NET assembly: " + e.getMessage());
            return null;
        }
        if (!image.isDotNetDll()) {
            warnings.add("not a .NET assembly DLL");
            return null;
        }
        return metadata(data, image, -1, regions(data, image), deadline, warnings);
    }

    /** Splits the file into runs that belong to one PE section. */
    private static List<Region> regions(byte[] data, PeImage image) {
        List<Region> regions = new ArrayList<>();
        int start = 0;
        String name = image.sectionAt(0);
        // PE sections start on a multiple of 512 bytes.
        for (int at = 512; at < data.length; at += 512) {
            String next = image.sectionAt(at);
            if (!next.equals(name)) {
                regions.add(new Region(name, start, at));
                start = at;
                name = next;
            }
        }
        regions.add(new Region(name, start, data.length));
        return regions;
    }

    /**
     * Reads a Webcil wrapper.
     *
     * @param data the module bytes
     * @param module the parsed module
     * @param deadline the time budget
     * @param warnings receives problems
     * @return the data, or null when the module is not a Webcil wrapper
     */
    public static Result webcil(
            byte[] data, WasmModule module, Deadline deadline, List<String> warnings) {
        if (!WebcilImage.isWebcil(data, module)) {
            return null;
        }
        WebcilImage image;
        try {
            image = WebcilImage.read(data, module);
        } catch (ParseException e) {
            warnings.add("unsupported Webcil module: " + e.getMessage());
            return invalid(WebcilImage.wrapperVersion(module), List.of());
        }
        return metadata(data, image, image.version(), List.of(), deadline, warnings);
    }

    /**
     * Copies the inner payload of a Webcil module.
     *
     * @param data the module bytes
     * @param module the parsed module
     * @return the payload, or null when the module is not a Webcil wrapper
     */
    public static byte[] webcilPayload(byte[] data, WasmModule module) {
        if (!WebcilImage.isWebcil(data, module)) {
            return null;
        }
        WasmModule.DataSegment sizes = module.dataSegments.get(0);
        WasmModule.DataSegment payload = module.dataSegments.get(1);
        int length = payload.length();
        if (sizes.length() >= 4) {
            long declared =
                    new ByteReader(data, sizes.offset(), sizes.offset() + sizes.length()).le32();
            length = (int) Math.min(length, declared);
        }
        return Arrays.copyOfRange(data, payload.offset(), payload.offset() + length);
    }
}
