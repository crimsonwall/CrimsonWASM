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

import com.crimsonwall.crimsonwasm.dotnet.DotNetReader;
import com.crimsonwall.crimsonwasm.engine.AnalysisOptions;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.CustomSection;
import com.crimsonwall.crimsonwasm.model.DotNetInfo;
import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.Limits;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.model.Severity;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.model.WasmString;
import com.crimsonwall.crimsonwasm.parser.ByteReader;
import com.crimsonwall.crimsonwasm.parser.Deadline;
import com.crimsonwall.crimsonwasm.parser.ParseException;
import com.crimsonwall.crimsonwasm.parser.WasmModule;
import com.crimsonwall.crimsonwasm.parser.WasmParser;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/** Runs the parser and all analysis steps for one module. Use one object for one module. */
public final class Analyzer {

    private final byte[] data;
    private final AnalysisOptions options;
    private final Deadline deadline;
    private final RuleScanner rules;
    private final VersionDetector versions;
    private final ToolchainDetector.Signs signs = new ToolchainDetector.Signs();
    private final List<WasmString> strings = new ArrayList<>();
    private final List<String> warnings = new ArrayList<>();
    private boolean stringsCut;

    /**
     * Makes an analyzer.
     *
     * @param data the module bytes
     * @param options the settings
     * @param secretRules the secret rules
     */
    public Analyzer(byte[] data, AnalysisOptions options, List<Rule> secretRules) {
        this(data, options, secretRules, List.of());
    }

    /**
     * Makes an analyzer that also hides the matches of more rules in the evidence text.
     *
     * @param data the module bytes
     * @param options the settings
     * @param secretRules the secret rules
     * @param maskOnly the rules that only hide text
     */
    public Analyzer(
            byte[] data, AnalysisOptions options, List<Rule> secretRules, List<Rule> maskOnly) {
        this.data = data;
        this.options = options;
        this.deadline = new Deadline(options.timeBudgetMillis());
        this.rules = new RuleScanner(secretRules, deadline, maskOnly);
        this.versions = new VersionDetector(deadline);
    }

    /**
     * Analyses a WebAssembly module or a PE file.
     *
     * @param sha256 the digest of the data
     * @return the result
     */
    public AnalysisResult run(String sha256) {
        if (data.length >= 4 && data[0] == 0 && data[1] == 'a' && data[2] == 's' && data[3] == 'm') {
            return wasm(sha256);
        }
        if (data.length >= 2 && data[0] == 'M' && data[1] == 'Z') {
            return pe(sha256);
        }
        warnings.add("not a WebAssembly or PE file");
        return empty(sha256, ModuleKind.UNKNOWN, true, warnings);
    }

    /**
     * Makes a result with no content.
     *
     * @param sha256 the digest
     * @param kind the kind
     * @param partial the partial flag
     * @param warnings the warnings
     * @return the result
     */
    public AnalysisResult empty(
            String sha256, ModuleKind kind, boolean partial, List<String> warnings) {
        return new AnalysisResult(
                sha256, data.length, kind, 0, partial, warnings, List.of(), List.of(), List.of(), 0,
                new Limits(0, -1), new Limits(0, -1), -1, List.of(), "unknown", "", List.of(),
                List.of(), List.of(), null);
    }

    /** Analyses a .NET DLL. */
    private AnalysisResult pe(String sha256) {
        DotNetReader.Result net = DotNetReader.pe(data, deadline, warnings);
        if (net == null) {
            return empty(sha256, ModuleKind.UNKNOWN, true, warnings);
        }
        for (DotNetReader.Region region : net.regions()) {
            extract(region.start(), region.end(), region.name(), net.userStart(), net.userEnd());
        }
        dotNetStrings(net);
        return finish(
                sha256,
                ModuleKind.DOTNET_PE,
                null,
                net,
                new ToolchainDetector.Toolchain(
                        ".NET", "PE file with a CLI header (confidence high)"));
    }

    /** Analyses a WebAssembly module. */
    private AnalysisResult wasm(String sha256) {
        WasmModule module = WasmParser.parse(data, deadline);
        warnings.addAll(module.warnings);
        ModuleKind kind = ModuleKind.WASM;
        DotNetReader.Result net = DotNetReader.webcil(data, module, deadline, warnings);
        if (net != null) {
            kind = ModuleKind.DOTNET_WEBCIL;
        }
        int userStart = net == null ? -1 : net.userStart();
        int userEnd = net == null ? -1 : net.userEnd();
        for (WasmModule.DataSegment s : module.dataSegments) {
            extract(
                    s.offset(),
                    s.offset() + s.length(),
                    "data[" + s.index() + "]",
                    userStart,
                    userEnd);
        }
        for (CustomSection c : module.customSections) {
            if (!"name".equals(c.name())) {
                int end = (int) (c.offset() + c.size());
                extract(afterName((int) c.offset(), end), end, c.name(), -1, -1);
            }
        }
        int min = options.minStringLength();
        for (WasmModule.Name n : module.nameEntries) {
            if (deadline.expired()) {
                break;
            }
            if (n.value().length() >= min && n.value().length() <= StringExtractor.MAX_LENGTH) {
                accept(n.value(), n.offset(), "name", "utf8");
            }
        }
        if (options.includeCodeStrings()) {
            for (WasmModule.Body b : module.bodies) {
                if (deadline.expired()) {
                    break;
                }
                extract(b.offset(), b.offset() + b.size(), "code", -1, -1);
            }
        }
        signs.goBuildInfo = GoBuildInfo.detect(data, module.dataSegments, versions, deadline);
        if (net != null) {
            dotNetStrings(net);
        }
        producers(module);
        debugSections(module);
        signs.cargoPath = versions.sawCargoPath();
        ToolchainDetector.Toolchain toolchain =
                net != null
                        ? new ToolchainDetector.Toolchain(
                                ".NET", "Webcil payload in the data segments (confidence high)")
                        : ToolchainDetector.detect(module, signs);
        return finish(sha256, kind, module, net, toolchain);
    }

    /** Skips the name at the start of a custom section. */
    private int afterName(int start, int end) {
        ByteReader r = new ByteReader(data, start, end);
        try {
            r.name();
        } catch (ParseException e) {
            return start;
        }
        return r.position();
    }

    /** Finds the strings in one part of the file. */
    private void extract(int start, int end, String section, int userStart, int userEnd) {
        int min = options.minStringLength();
        StringExtractor.utf8(
                data, start, end, min, deadline, (v, o, e) -> accept(v, o, section, e));
        StringExtractor.utf16(
                data,
                start,
                end,
                min,
                deadline,
                (v, o, e) -> {
                    // The user string heap gives these strings with exact limits.
                    if (o < userStart || o >= userEnd) {
                        accept(v, o, section, e);
                    }
                });
    }

    /** Adds the user strings and the assembly versions. */
    private void dotNetStrings(DotNetReader.Result net) {
        for (var s : net.userStrings()) {
            if (deadline.expired()) {
                break;
            }
            if (s.value().length() >= options.minStringLength()) {
                String value =
                        s.value().length() > StringExtractor.MAX_LENGTH
                                ? s.value().substring(0, StringExtractor.MAX_LENGTH)
                                : s.value();
                accept(value, s.offset(), "#US", "utf16le");
            }
        }
        DotNetInfo info = net.info();
        if (info.valid()) {
            if (!info.assemblyName().isEmpty()) {
                versions.add(
                        info.assemblyName(),
                        info.assemblyVersion(),
                        ".NET metadata",
                        "high",
                        net.assemblyOffset());
            }
            for (var ref : net.references()) {
                versions.add(ref.name(), ref.version(), ".NET metadata", "high", ref.offset());
            }
        }
    }

    /** Stores one string and runs all text checks. */
    private void accept(String value, long offset, String section, String encoding) {
        if (strings.size() < options.maxStrings()) {
            strings.add(new WasmString(value, offset, section, encoding));
        } else {
            stringsCut = true;
        }
        rules.scan(value, offset, section, encoding);
        versions.scan(value, offset);
        signs.scan(value);
    }

    /** Reads versions from the producers sections. */
    private void producers(WasmModule module) {
        for (CustomSection c : module.customSections) {
            if (!"producers".equals(c.name())) {
                continue;
            }
            for (Map.Entry<String, String> e : c.fields().entrySet()) {
                // A language entry gives an edition, not a component version.
                if (e.getKey().startsWith("language.")) {
                    continue;
                }
                String name = e.getKey().substring(e.getKey().indexOf('.') + 1);
                // The value can hold a commit and a date after the number.
                String version = e.getValue().split(" ", 2)[0];
                versions.add(name, version, "producers", "high", c.offset());
            }
        }
    }

    /** Reports debug sections and debug file links. */
    private void debugSections(WasmModule module) {
        for (CustomSection c : module.customSections) {
            int size = (int) c.size();
            if ("name".equals(c.name())) {
                rules.add(
                        "name-section", FindingCategory.DEBUG, Severity.LOW,
                        "Function name section", "name", c.offset(), size,
                        "The module keeps function names. Section size: " + size + " bytes.");
            } else if (c.name().startsWith(".debug_")) {
                rules.add(
                        "dwarf-section", FindingCategory.DEBUG, Severity.LOW,
                        "DWARF debug section", c.name(), c.offset(), size,
                        "The module keeps debug data. Section size: " + size + " bytes.");
            } else if ("sourceMappingURL".equals(c.name())
                    || "external_debug_info".equals(c.name())) {
                String url = c.fields().getOrDefault("url", "");
                boolean map = "sourceMappingURL".equals(c.name());
                rules.add(
                        map ? "source-map" : "external-debug", FindingCategory.SOURCE_MAP,
                        Severity.LOW,
                        map ? "Source map reference" : "External debug file reference", url,
                        c.offset(), size, "Target: " + url);
            }
        }
    }

    /** Returns true for a .NET framework reference. These would hide the important findings. */
    private static boolean isFramework(VersionInfo v) {
        String name = v.component();
        return ".NET metadata".equals(v.source())
                && (name.startsWith("System.")
                        || name.startsWith("Microsoft.")
                        || "System".equals(name)
                        || "mscorlib".equals(name)
                        || "netstandard".equals(name));
    }

    /** Builds the final result. */
    private AnalysisResult finish(
            String sha256,
            ModuleKind kind,
            WasmModule module,
            DotNetReader.Result net,
            ToolchainDetector.Toolchain toolchain) {
        List<VersionInfo> found = versions.results();
        int count = 0;
        for (VersionInfo v : found) {
            // A low confidence version never gives a finding.
            if (!"low".equals(v.confidence()) && !isFramework(v) && count++ < 100) {
                String text = v.component() + " " + v.version();
                rules.add(
                        "version", FindingCategory.VERSION, Severity.INFO,
                        "Component version", text, v.offset(), -1,
                        "Source: " + v.source() + ", confidence " + v.confidence() + ".");
            }
        }
        boolean partial = module != null && module.partial;
        if (stringsCut) {
            warnings.add("the string list is not complete: the limit is " + options.maxStrings());
        }
        if (rules.limited()) {
            warnings.add("a rule reached its limit; findings can be incomplete");
        }
        if (deadline.wasHit()) {
            warnings.add("time budget ended; the result is not complete");
            partial = true;
        }
        if (net != null && !net.info().valid()) {
            partial = true;
        }
        DotNetInfo info = net == null ? null : net.info();
        if (module == null) {
            return new AnalysisResult(
                    sha256, data.length, kind, 0, partial, warnings, List.of(), List.of(),
                    List.of(), 0, new Limits(0, -1), new Limits(0, -1), -1, List.of(),
                    toolchain.name(), toolchain.reason(), found, strings, secretFindings(), info);
        }
        Limits none = new Limits(0, -1);
        return new AnalysisResult(
                sha256,
                data.length,
                kind,
                module.version,
                partial,
                warnings,
                module.sections,
                module.imports,
                module.exports,
                module.bodies.size(),
                module.memory == null ? none : module.memory,
                module.table == null ? none : module.table,
                module.startFunction,
                module.customSections,
                toolchain.name(),
                toolchain.reason(),
                found,
                strings,
                secretFindings(),
                info);
    }

    /** Returns the findings. A private key finding covers the full key, not only the header. */
    private List<Finding> secretFindings() {
        return rules.findings().stream()
                .map(
                        f ->
                                PrivateKeyBlock.RULE_ID.equals(f.ruleId())
                                        ? new Finding(
                                                f.ruleId(),
                                                f.category(),
                                                f.severity(),
                                                f.title(),
                                                f.maskedEvidence(),
                                                f.offset(),
                                                PrivateKeyBlock.byteLength(
                                                        data, f.offset(), f.length()),
                                                f.detail())
                                        : f)
                .toList();
    }
}
