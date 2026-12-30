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

import com.crimsonwall.crimsonwasm.model.CustomSection;
import com.crimsonwall.crimsonwasm.model.WasmExport;
import com.crimsonwall.crimsonwasm.model.WasmImport;
import com.crimsonwall.crimsonwasm.parser.WasmModule;
import java.util.HashSet;
import java.util.Locale;
import java.util.Set;

/** Decides which tool made a module. */
final class ToolchainDetector {

    /** The toolchain name and the reason. The reason ends with the confidence. */
    record Toolchain(String name, String reason) {}

    /** Signs from the extracted strings. */
    static final class Signs {
        boolean tinygo;
        boolean emscripten;
        boolean assemblyScript;
        boolean rustPath;
        boolean cargoPath;
        boolean goBuildInfo;

        /** Records the signs in one string. */
        void scan(String value) {
            tinygo |= value.contains("tinygo");
            emscripten |= value.contains("emscripten");
            assemblyScript |= value.contains("~lib/");
            rustPath |= value.contains("/rustc/");
        }
    }

    /** This class has static methods only. */
    private ToolchainDetector() {}

    /** Makes a result with a confidence. */
    private static Toolchain of(String name, String reason, String confidence) {
        return new Toolchain(name, reason + " (confidence " + confidence + ")");
    }

    /** Selects the toolchain. Strong signs come first. */
    static Toolchain detect(WasmModule module, Signs signs) {
        for (CustomSection s : module.customSections) {
            if (!"producers".equals(s.name())) {
                continue;
            }
            String all = s.fields().toString().toLowerCase(Locale.ROOT);
            if (all.contains("tinygo")) {
                return of("TinyGo", "producers section lists TinyGo", "high");
            }
            if (all.contains("assemblyscript")) {
                return of("AssemblyScript", "producers section lists AssemblyScript", "high");
            }
            if (all.contains("language.rust") || all.contains("rustc")) {
                return of("Rust", "producers section lists Rust", "high");
            }
            if (all.contains("language.go=")) {
                return of("Go", "producers section lists Go", "high");
            }
            if (all.contains("emscripten") || all.contains("emcc")) {
                return of("Emscripten", "producers section lists Emscripten", "high");
            }
        }
        boolean goImports = false;
        boolean bindgen = false;
        boolean emscripten = false;
        for (WasmImport i : module.imports) {
            goImports |= "go".equals(i.module()) || "gojs".equals(i.module());
            bindgen |= i.name().startsWith("__wbindgen") || i.name().startsWith("__wbg_");
            emscripten |= i.name().startsWith("emscripten_") || i.name().startsWith("_emscripten");
        }
        Set<String> exports = new HashSet<>();
        for (WasmExport e : module.exports) {
            exports.add(e.name());
            bindgen |= e.name().startsWith("__wbindgen");
            emscripten |= e.name().startsWith("emscripten_stack");
        }
        if (signs.tinygo) {
            return of("TinyGo", "text refers to tinygo", "medium");
        }
        if (signs.goBuildInfo) {
            return of("Go", "Go build information is present", "high");
        }
        if (goImports) {
            return of("Go", "imports use the Go JavaScript module", "medium");
        }
        if (bindgen) {
            return of("Rust", "wasm-bindgen names are present", "high");
        }
        if (signs.cargoPath) {
            return of("Rust", "Cargo registry paths are present", "medium");
        }
        if (emscripten) {
            return of("Emscripten", "Emscripten runtime names are present", "high");
        }
        if (exports.contains("__new") && exports.contains("__pin")) {
            return of("AssemblyScript", "AssemblyScript runtime exports are present", "high");
        }
        if (signs.assemblyScript) {
            return of("AssemblyScript", "text refers to the AssemblyScript library", "medium");
        }
        if (signs.rustPath) {
            return of("Rust", "Rust compiler paths are present", "medium");
        }
        if (signs.emscripten) {
            return of("Emscripten", "text refers to Emscripten", "low");
        }
        for (CustomSection s : module.customSections) {
            if ("producers".equals(s.name()) && s.fields().toString().contains("clang")) {
                return of("C/C++ (clang)", "producers section lists clang", "medium");
            }
        }
        return new Toolchain("unknown", "");
    }
}
