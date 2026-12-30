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

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.CustomSection;
import com.crimsonwall.crimsonwasm.model.DotNetInfo;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.model.WasmExport;
import com.crimsonwall.crimsonwasm.model.WasmImport;
import com.crimsonwall.crimsonwasm.model.WasmSection;
import com.crimsonwall.crimsonwasm.model.WasmString;

/**
 * Builds the text record for the stock passive scan rules. It holds full string values, also
 * secrets, because the rules need them.
 */
public final class DerivedText {

    private final StringBuilder out = new StringBuilder();
    private final int max;

    /** Makes an empty text with a size limit. */
    private DerivedText(int max) {
        this.max = max;
    }

    /** Returns true at the size limit. */
    private boolean full() {
        return out.length() >= max;
    }

    /** Adds one line. Control characters from the file become spaces. */
    private void line(String text) {
        if (full()) {
            return;
        }
        int length = Math.min(text.length(), max - out.length());
        for (int i = 0; i < length; i++) {
            char c = text.charAt(i);
            out.append(c < 0x20 && c != '\t' ? ' ' : c);
        }
        out.append('\n');
    }

    /**
     * Builds the text.
     *
     * @param r the result
     * @param maxChars the largest length
     * @return the text
     */
    public static String build(AnalysisResult r, int maxChars) {
        DerivedText t = new DerivedText(Math.max(0, maxChars));
        t.line("sha256: " + r.sha256());
        t.line("kind: " + r.kind());
        t.line("size: " + r.size());
        t.line("wasm version: " + r.wasmVersion());
        t.line("partial: " + r.partial());
        t.line("toolchain: " + r.toolchain() + " " + r.toolchainReason());
        for (String w : r.warnings()) {
            t.line("warning: " + w);
        }
        for (VersionInfo v : r.versions()) {
            t.line("version: " + v.component() + " " + v.version() + " (" + v.confidence() + ")");
        }
        DotNetInfo d = r.dotNet();
        if (d != null) {
            t.line("assembly: " + d.assemblyName() + " " + d.assemblyVersion());
            t.line("target framework: " + d.targetFramework());
            d.references().forEach(ref -> t.line("reference: " + ref));
        }
        for (WasmSection s : r.sections()) {
            t.line("section: " + s.name() + " offset=" + s.offset() + " size=" + s.size());
        }
        for (WasmImport i : r.imports()) {
            if (t.full()) {
                break;
            }
            t.line("import: " + i.module() + "." + i.name() + " " + i.kind() + " " + i.signature());
        }
        for (WasmExport e : r.exports()) {
            if (t.full()) {
                break;
            }
            t.line("export: " + e.name() + " " + e.kind() + " " + e.signature());
        }
        for (CustomSection c : r.customSections()) {
            t.line("custom: " + c.name() + " " + c.fields());
        }
        t.line("strings:");
        for (WasmString s : r.strings()) {
            if (t.full()) {
                break;
            }
            t.line(s.value());
        }
        int length = Math.min(t.out.length(), t.max);
        // Do not cut a surrogate pair.
        if (length > 0 && Character.isHighSurrogate(t.out.charAt(length - 1))) {
            length--;
        }
        return t.out.substring(0, length);
    }
}
