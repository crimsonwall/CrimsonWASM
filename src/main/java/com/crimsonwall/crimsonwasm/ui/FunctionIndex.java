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
package com.crimsonwall.crimsonwasm.ui;

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.WasmExport;
import com.crimsonwall.crimsonwasm.model.WasmImport;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The function list and the links in the WAT text. The function index space starts with the
 * imported functions. The function count of the result holds the functions of the module only.
 */
final class FunctionIndex {

    /** One row of the function list. */
    record Row(int index, String name, String signature, boolean imported) {}

    private static final Pattern CALL =
            Pattern.compile("\\b(?:return_)?call\\s+(?:\\$func_)?(\\d{1,9})\\b");
    private static final Pattern NAMED_CALL =
            Pattern.compile("\\b(?:return_)?call\\s+\\$([^\\s()]{1,512})");
    private static final Pattern OFFSET =
            Pattern.compile("^\\s*(?:\\(;\\s*|;;\\s*)?(0x[0-9a-fA-F]{1,8}|[0-9a-fA-F]{6,8})\\b");

    private FunctionIndex() {}

    static List<Row> rows(AnalysisResult result) {
        List<Row> rows = new ArrayList<>();
        int index = 0;
        for (WasmImport i : result.imports()) {
            if ("func".equals(i.kind())) {
                rows.add(new Row(index++, i.module() + "." + i.name(), i.signature(), true));
            }
        }
        Map<Integer, WasmExport> exports = new HashMap<>();
        result.exports().stream()
                .filter(x -> "func".equals(x.kind()))
                .forEach(x -> exports.putIfAbsent(x.index(), x));
        for (int n = 0; n < result.functionCount(); n++, index++) {
            WasmExport x = exports.get(index);
            rows.add(
                    new Row(
                            index,
                            x == null ? "func_" + index : x.name(),
                            x == null ? "" : x.signature(),
                            false));
        }
        return rows;
    }

    /** Returns the called function of a WAT line, or -1. */
    static int callTarget(String line, List<Row> rows) {
        Matcher m = CALL.matcher(line);
        if (m.find()) {
            return Integer.parseInt(m.group(1));
        }
        Matcher named = NAMED_CALL.matcher(line);
        if (named.find()) {
            for (Row row : rows) {
                if (row.name().equals(named.group(1))) {
                    return row.index();
                }
            }
        }
        return -1;
    }

    /** Returns the file offset at the start of a WAT line, or -1. */
    static long offset(String line) {
        Matcher m = OFFSET.matcher(line);
        if (!m.find()) {
            return -1;
        }
        String value = m.group(1);
        return Long.parseLong(value.startsWith("0x") ? value.substring(2) : value, 16);
    }
}
