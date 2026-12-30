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
package com.crimsonwall.crimsonwasm.model;

import java.util.List;

/**
 * The full result of analysing one module. The engine never throws for bad input. It returns a
 * result with partial=true and a warning instead. Lists are never null. For a .NET file, the WASM
 * lists (sections, imports, exports, functions, customSections) are empty and dotNet is set.
 */
public record AnalysisResult(
        String sha256,
        long size,
        ModuleKind kind,
        int wasmVersion,
        boolean partial,
        List<String> warnings,
        List<WasmSection> sections,
        List<WasmImport> imports,
        List<WasmExport> exports,
        int functionCount,
        Limits memory,
        Limits table,
        int startFunction,
        List<CustomSection> customSections,
        String toolchain,
        String toolchainReason,
        List<VersionInfo> versions,
        List<WasmString> strings,
        List<Finding> findings,
        DotNetInfo dotNet) {}
