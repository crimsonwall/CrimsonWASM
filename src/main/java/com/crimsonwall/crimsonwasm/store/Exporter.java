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
package com.crimsonwall.crimsonwasm.store;

import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.model.WasmString;
import java.io.IOException;
import java.io.Writer;
import java.net.URI;
import java.util.List;
import net.sf.json.JSONArray;
import net.sf.json.JSONObject;

/** Builds file names and export documents. Secrets are masked unless the caller asks to reveal. */
public final class Exporter {

    private static final int MAX_NAME = 64;

    private Exporter() {}

    /**
     * Returns a safe base name from a URL. It holds only letters, digits, dot, dash and underscore.
     * It has no leading dot, so a URL cannot control the target folder.
     */
    public static String baseName(String url) {
        String path = "";
        if (url != null) {
            try {
                String parsed = URI.create(url).getPath();
                path = parsed == null ? url : parsed;
            } catch (IllegalArgumentException e) {
                path = url.split("[?#]", 2)[0];
            }
        }
        String last = path.substring(Math.max(path.lastIndexOf('/'), path.lastIndexOf('\\')) + 1);
        String clean = last.replaceAll("[^A-Za-z0-9._-]", "_").replaceAll("^\\.+", "");
        if (clean.length() > MAX_NAME) {
            clean = clean.substring(clean.length() - MAX_NAME).replaceAll("^\\.+", "");
        }
        return clean.isEmpty() ? "module" : clean;
    }

    /** Returns the export file name of a module. */
    public static String fileName(ModuleEntry entry) {
        String base = baseName(entry.name());
        String extension = entry.kind() == ModuleKind.DOTNET_PE ? ".dll" : ".wasm";
        int dot = base.lastIndexOf('.');
        if (dot > 0) {
            String old = base.substring(dot).toLowerCase(java.util.Locale.ROOT);
            if (old.equals(".wasm") || old.equals(".dll")) {
                base = base.substring(0, dot);
            }
        }
        String id = entry.id().replace(ModuleEntry.PLACEHOLDER_PREFIX, "");
        return base + "-" + id.substring(0, Math.min(12, id.length())) + extension;
    }

    /** Returns the analysis of one module as JSON. */
    public static String json(ModuleEntry entry, Masker masker, byte[] data, boolean reveal) {
        JSONObject root = new JSONObject();
        root.put("sha256", entry.id());
        root.put("name", entry.name());
        root.put("size", entry.size());
        root.put("kind", entry.kind().name());
        root.put("state", entry.state().name());
        root.put("toolchain", text(entry.toolchain(), masker, reveal));
        root.put("toolchainReason", text(entry.toolchainReason(), masker, reveal));
        root.put("partial", entry.partial());
        root.put("assembly", text(entry.assemblyName(), masker, reveal));
        root.put("assemblyVersion", text(entry.assemblyVersion(), masker, reveal));
        JSONArray versions = new JSONArray();
        for (VersionInfo v : entry.versions()) {
            JSONObject o = new JSONObject();
            o.put("component", text(v.component(), masker, reveal));
            o.put("version", text(v.version(), masker, reveal));
            o.put("source", text(v.source(), masker, reveal));
            o.put("confidence", v.confidence());
            o.put("offset", v.offset());
            versions.add(o);
        }
        root.put("versions", versions);
        JSONArray findings = new JSONArray();
        for (Finding f : entry.findings()) {
            JSONObject o = new JSONObject();
            o.put("ruleId", f.ruleId());
            o.put("category", f.category().name());
            o.put("severity", f.severity().name());
            o.put("title", text(f.title(), masker, reveal));
            o.put("evidence", evidence(f, masker, data, reveal));
            o.put("offset", f.offset());
            o.put("length", f.length());
            findings.add(o);
        }
        root.put("findings", findings);
        JSONArray locations = new JSONArray();
        for (Location l : entry.locations()) {
            JSONObject o = new JSONObject();
            o.put("url", l.url());
            o.put("method", l.method());
            o.put("status", l.status());
            o.put("historyId", l.historyId());
            o.put("source", l.source());
            o.put("hits", l.hits());
            locations.add(o);
        }
        root.put("locations", locations);
        return root.toString(2);
    }

    /** Returns module text, masked unless reveal is true. */
    private static String text(String value, Masker masker, boolean reveal) {
        return reveal ? value : masker.mask(value);
    }

    /** Returns the evidence text of a finding, masked unless reveal is true. */
    public static String evidence(Finding finding, Masker masker, byte[] data, boolean reveal) {
        if (reveal) {
            String value = Masker.reveal(finding, data);
            return value == null ? finding.maskedEvidence() : value;
        }
        return masker.mask(finding.maskedEvidence());
    }

    /** Writes the strings as CSV. It protects spreadsheet programs from formula text. */
    public static void csv(Writer out, List<WasmString> strings, Masker masker, boolean reveal)
            throws IOException {
        out.write("offset,section,encoding,value\r\n");
        for (WasmString s : strings) {
            out.write(
                    s.offset()
                            + ","
                            + cell(text(s.section(), masker, reveal))
                            + ","
                            + cell(s.encoding())
                            + ","
                            + cell(reveal ? s.value() : masker.mask(s))
                            + "\r\n");
        }
    }

    static String cell(String value) {
        String v = value == null ? "" : value;
        if (!v.isEmpty() && "=+-@\t\r".indexOf(v.charAt(0)) >= 0) {
            v = "'" + v;
        }
        return '"' + v.replace("\"", "\"\"") + '"';
    }
}
