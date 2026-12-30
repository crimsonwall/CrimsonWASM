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
package com.crimsonwall.crimsonwasm.parser;

import com.crimsonwall.crimsonwasm.model.CustomSection;
import com.crimsonwall.crimsonwasm.model.Limits;
import com.crimsonwall.crimsonwasm.model.WasmExport;
import com.crimsonwall.crimsonwasm.model.WasmImport;
import com.crimsonwall.crimsonwasm.model.WasmSection;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** The parsed structure of one module. All offsets are file offsets. */
public final class WasmModule {

    /** One function type with its display text. */
    public record FuncType(List<String> params, List<String> results, String signature) {}

    /** One data segment. The memory address is -1 when it is not a constant. */
    public record DataSegment(int index, int offset, int length, long address) {}

    /** One function body. The offset starts at the local declarations. */
    public record Body(int offset, int size) {}

    /** One name from the name section, with its file offset. */
    public record Name(String value, int offset, int length) {}

    // Header data and warnings.
    public int version;
    public boolean component;
    public boolean partial;
    public final List<String> warnings = new ArrayList<>();
    // Section content, in file order.
    public final List<WasmSection> sections = new ArrayList<>();
    public final List<FuncType> types = new ArrayList<>();
    public final List<WasmImport> imports = new ArrayList<>();
    public final List<WasmExport> exports = new ArrayList<>();
    public final List<CustomSection> customSections = new ArrayList<>();
    public final List<DataSegment> dataSegments = new ArrayList<>();
    public final List<Body> bodies = new ArrayList<>();
    public final List<Name> nameEntries = new ArrayList<>();

    /** The type index of each function. Imported functions come first. */
    public final List<Integer> functionTypes = new ArrayList<>();

    /** The function names, keyed by function index. */
    public final Map<Integer, String> functionNames = new HashMap<>();

    /** The values of constant i32 globals, keyed by global index. */
    public final Map<Integer, Long> globalValues = new HashMap<>();

    // Counts and limits. A null limit means that the module has none.
    public int importedFunctions;
    public int globalCount;
    public Limits memory;
    public Limits table;
    public int startFunction = -1;

    /**
     * Gets the type of a function.
     *
     * @param function the function index
     * @return the type, or null when unknown
     */
    public FuncType typeOfFunction(int function) {
        if (function < 0 || function >= functionTypes.size()) {
            return null;
        }
        int type = functionTypes.get(function);
        return type >= 0 && type < types.size() ? types.get(type) : null;
    }

    /**
     * Gets the display name of a function. Uses the name section, then exports and imports.
     *
     * @param function the function index
     * @return the name
     */
    public String functionName(int function) {
        String name = functionNames.get(function);
        return name == null || name.isEmpty() ? "func_" + function : name;
    }
}
