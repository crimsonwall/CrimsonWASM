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
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Reads the WebAssembly binary format. It never throws for bad input. */
public final class WasmParser {

    private static final int MAX_ITEMS = 1_000_000;
    private static final int MAX_SECTIONS = 10_000;
    private static final int MAX_PARAMS = 1_000;
    private static final int MAX_WARNINGS = 50;
    /** The largest number of list items in all sections of one module. */
    private static final int MAX_TOTAL_ITEMS = 2_000_000;

    private static final String[] SECTION_NAMES = {
        "custom", "type", "import", "function", "table", "memory", "global",
        "export", "start", "element", "code", "data", "datacount", "tag"
    };

    private final byte[] data;
    private final Deadline deadline;
    private final WasmModule module = new WasmModule();

    /** The number of list items that the parser read. */
    private long items;

    /** One bit for each standard section id that the parser read. */
    private int seenSections;

    /** The defined function count and offsets wait for all imports. */
    private final List<Integer> definedTypes = new ArrayList<>();

    /** Makes a parser for one module. */
    private WasmParser(byte[] data, Deadline deadline) {
        this.data = data;
        this.deadline = deadline;
    }

    /**
     * Parses a module.
     *
     * @param data the module bytes
     * @param deadline the time budget
     * @return the module, never null
     */
    public static WasmModule parse(byte[] data, Deadline deadline) {
        WasmParser parser = new WasmParser(data, deadline);
        parser.run();
        return parser.module;
    }

    /** Reads the header and all sections. */
    private void run() {
        if (data.length < 8 || data[0] != 0 || data[1] != 'a' || data[2] != 's' || data[3] != 'm') {
            fail("not a WebAssembly header");
            return;
        }
        module.version =
                (data[4] & 0xFF) | (data[5] & 0xFF) << 8 | (data[6] & 0xFF) << 16 | data[7] << 24;
        // The component format sets the layer field to 1.
        if (data[6] == 1 && data[7] == 0) {
            module.component = true;
            warn("WebAssembly component format: not analysed");
            module.partial = true;
            return;
        }
        if (module.version != 1) {
            fail("unsupported WebAssembly version " + module.version);
            return;
        }
        ByteReader reader = new ByteReader(data, 8, data.length);
        try {
            while (reader.remaining() > 0) {
                if (deadline.expired()) {
                    fail("time budget ended during the section walk");
                    return;
                }
                if (module.sections.size() >= MAX_SECTIONS) {
                    fail("too many sections");
                    return;
                }
                section(reader);
            }
        } catch (ParseException e) {
            fail(e.getMessage());
        }
        finishFunctions();
    }

    /** Reads one section. */
    private void section(ByteReader reader) {
        int headerOffset = reader.position();
        int id = reader.u8();
        long size = reader.u32();
        if (size > reader.remaining()) {
            fail("section at offset " + headerOffset + " is cut: it needs " + size + " bytes");
            size = reader.remaining();
        }
        int start = reader.skip(size);
        ByteReader body = new ByteReader(data, start, start + (int) size);
        String name = id < SECTION_NAMES.length ? SECTION_NAMES[id] : "unknown_" + id;
        try {
            if (id == 0) {
                String custom = body.name();
                module.sections.add(new WasmSection(custom, 0, start, size));
                custom(custom, start, (int) size, body);
                return;
            }
            module.sections.add(new WasmSection(name, id, start, size));
            // The specification permits each standard section one time only.
            if (id < SECTION_NAMES.length) {
                if ((seenSections & (1 << id)) != 0) {
                    fail("section " + name + " occurs more than one time: not read");
                    return;
                }
                seenSections |= 1 << id;
            }
            known(id, body);
        } catch (ParseException e) {
            fail("section " + name + ": " + e.getMessage());
        }
    }

    /** Reads a section with a standard id. */
    private void known(int id, ByteReader body) {
        switch (id) {
            case 1 -> types(body);
            case 2 -> imports(body);
            case 3 -> functions(body);
            case 4 -> tables(body);
            case 5 -> memories(body);
            case 6 -> globals(body);
            case 7 -> exports(body);
            case 8 -> module.startFunction = (int) Math.min(body.u32(), Integer.MAX_VALUE);
            case 10 -> code(body);
            case 11 -> dataSection(body);
            case 9, 12, 13 -> {
                // The engine does not need the element, data count or tag content.
            }
            default -> warn("unknown section id " + id);
        }
    }

    /** Reads a list size and adds it to the total of the module. */
    private int count(ByteReader r, int max) {
        int n = r.count(max);
        items += n;
        if (items > MAX_TOTAL_ITEMS) {
            throw r.error("too many items in the module");
        }
        return n;
    }

    /** Stops the section when no time remains. */
    private void checkTime() {
        if (deadline.expired()) {
            throw new ParseException("time budget ended", 0);
        }
    }

    /**
     * Gets the text of one value type.
     *
     * @param r the reader
     * @return the type name
     */
    public static String valueType(ByteReader r) {
        int b = r.u8();
        return switch (b) {
            case 0x7F -> "i32";
            case 0x7E -> "i64";
            case 0x7D -> "f32";
            case 0x7C -> "f64";
            case 0x7B -> "v128";
            case 0x70 -> "funcref";
            case 0x6F -> "externref";
            case 0x69 -> "exnref";
            case 0x63 -> "(ref null " + heapType(r) + ")";
            case 0x64 -> "(ref " + heapType(r) + ")";
            default -> throw r.error("unknown value type " + b);
        };
    }

    /**
     * Gets the text of one heap type.
     *
     * @param r the reader
     * @return the heap type name
     */
    public static String heapType(ByteReader r) {
        long v = r.signed(33);
        if (v >= 0) {
            return Long.toString(v);
        }
        return switch ((int) v) {
            case -16 -> "func";
            case -17 -> "extern";
            case -23 -> "exn";
            default -> "heap" + v;
        };
    }

    /** Reads the type section. */
    private void types(ByteReader r) {
        int n = count(r, MAX_ITEMS);
        for (int i = 0; i < n; i++) {
            checkTime();
            if (r.u8() != 0x60) {
                throw r.error("unsupported type form");
            }
            List<String> params = valueTypes(r);
            List<String> results = valueTypes(r);
            String signature =
                    "(" + String.join(", ", params) + ") -> (" + String.join(", ", results) + ")";
            module.types.add(new WasmModule.FuncType(params, results, signature));
        }
    }

    /** Reads a list of value types. */
    private List<String> valueTypes(ByteReader r) {
        int n = count(r, MAX_PARAMS);
        List<String> list = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            list.add(valueType(r));
        }
        return list;
    }

    /** Gets the signature text of a type index. */
    private String typeSignature(long index) {
        return index < module.types.size()
                ? module.types.get((int) index).signature()
                : "type " + index;
    }

    /** Reads memory or table limits. */
    private static Limits limits(ByteReader r) {
        int flags = r.u8();
        if (flags > 7) {
            throw r.error("unknown limits flags");
        }
        long min = r.u64();
        long max = (flags & 1) != 0 ? r.u64() : -1;
        return new Limits(min, max);
    }

    /** Formats limits. */
    private static String limitText(Limits l) {
        return "min=" + l.min() + (l.max() < 0 ? "" : " max=" + l.max());
    }

    /** Reads the import section. */
    private void imports(ByteReader r) {
        int n = count(r, MAX_ITEMS);
        for (int i = 0; i < n; i++) {
            checkTime();
            String mod = r.name();
            String name = r.name();
            int kind = r.u8();
            String kindName;
            String signature;
            switch (kind) {
                case 0 -> {
                    long type = r.u32();
                    kindName = "func";
                    signature = typeSignature(type);
                    module.functionTypes.add((int) Math.min(type, Integer.MAX_VALUE));
                    module.functionNames.put(module.importedFunctions, mod + "." + name);
                    module.importedFunctions++;
                }
                case 1 -> {
                    String ref = valueType(r);
                    Limits l = limits(r);
                    kindName = "table";
                    signature = ref + " " + limitText(l);
                    if (module.table == null) {
                        module.table = l;
                    }
                }
                case 2 -> {
                    Limits l = limits(r);
                    kindName = "memory";
                    signature = limitText(l);
                    if (module.memory == null) {
                        module.memory = l;
                    }
                }
                case 3 -> {
                    String type = valueType(r);
                    kindName = "global";
                    signature = (r.u8() != 0 ? "mut " : "") + type;
                    module.globalCount++;
                }
                case 4 -> {
                    r.u8();
                    kindName = "tag";
                    signature = typeSignature(r.u32());
                }
                default -> throw r.error("unknown import kind " + kind);
            }
            module.imports.add(new WasmImport(mod, name, kindName, signature));
        }
    }

    /** Reads the function section. */
    private void functions(ByteReader r) {
        int n = count(r, MAX_ITEMS);
        for (int i = 0; i < n; i++) {
            definedTypes.add((int) Math.min(r.u32(), Integer.MAX_VALUE));
        }
    }

    /** Reads the table section. */
    private void tables(ByteReader r) {
        int n = count(r, MAX_ITEMS);
        for (int i = 0; i < n; i++) {
            checkTime();
            // A table with an init expression starts with 0x40 0x00.
            boolean init = r.peek() == 0x40;
            if (init) {
                r.u8();
                r.u8();
            }
            valueType(r);
            Limits l = limits(r);
            if (module.table == null) {
                module.table = l;
            }
            if (init) {
                constant(r);
            }
        }
    }

    /** Reads the memory section. */
    private void memories(ByteReader r) {
        int n = count(r, MAX_ITEMS);
        for (int i = 0; i < n; i++) {
            checkTime();
            Limits l = limits(r);
            if (module.memory == null) {
                module.memory = l;
            }
        }
    }

    /** Reads the global section. */
    private void globals(ByteReader r) {
        int n = count(r, MAX_ITEMS);
        for (int i = 0; i < n; i++) {
            checkTime();
            valueType(r);
            r.u8();
            Long value = constant(r);
            if (value != null) {
                module.globalValues.put(module.globalCount, value);
            }
            module.globalCount++;
        }
    }

    /** Skips a constant expression. Returns the value when it is one integer constant. */
    private Long constant(ByteReader r) {
        Long value = null;
        int count = 0;
        while (true) {
            checkTime();
            int op = r.u8();
            if (op == 0x0B) {
                return count == 1 ? value : null;
            }
            count++;
            switch (op) {
                case 0x41 -> value = r.signed(32);
                case 0x42 -> value = r.signed(64);
                case 0x43 -> r.skip(4);
                case 0x44 -> r.skip(8);
                case 0x23, 0xD2 -> r.u32();
                case 0xD0 -> heapType(r);
                case 0x6A, 0x6B, 0x6C, 0x7C, 0x7D, 0x7E -> {
                    // Extended constant arithmetic has no immediate.
                }
                case 0xFD -> {
                    if (r.u32() != 12) {
                        throw r.error("unknown constant instruction");
                    }
                    r.skip(16);
                }
                default -> throw r.error("unknown constant instruction " + op);
            }
        }
    }

    /** Reads the export section. */
    private void exports(ByteReader r) {
        String[] kinds = {"func", "table", "memory", "global", "tag"};
        int n = count(r, MAX_ITEMS);
        for (int i = 0; i < n; i++) {
            checkTime();
            String name = r.name();
            int kind = r.u8();
            if (kind >= kinds.length) {
                throw r.error("unknown export kind " + kind);
            }
            int index = (int) Math.min(r.u32(), Integer.MAX_VALUE);
            module.exports.add(new WasmExport(name, kinds[kind], "", index));
        }
    }

    /** Records the function bodies. */
    private void code(ByteReader r) {
        int n = count(r, MAX_ITEMS);
        for (int i = 0; i < n; i++) {
            checkTime();
            long size = r.u32();
            if (size > r.remaining()) {
                fail("function body " + i + " is cut at offset " + r.position());
                size = r.remaining();
            }
            int offset = r.skip(size);
            module.bodies.add(new WasmModule.Body(offset, (int) size));
        }
    }

    /** Records the data segments. */
    private void dataSection(ByteReader r) {
        int n = count(r, MAX_ITEMS);
        for (int i = 0; i < n; i++) {
            checkTime();
            long flags = r.u32();
            long address = -1;
            if (flags == 2) {
                r.u32();
            }
            if (flags == 0 || flags == 2) {
                Long value = constant(r);
                if (value != null) {
                    address = value & 0xFFFFFFFFL;
                }
            } else if (flags != 1) {
                throw r.error("unknown data segment flags");
            }
            long size = r.u32();
            if (size > r.remaining()) {
                fail("data segment " + i + " is cut at offset " + r.position());
                size = r.remaining();
            }
            int offset = r.skip(size);
            module.dataSegments.add(new WasmModule.DataSegment(i, offset, (int) size, address));
        }
    }

    /** Reads one custom section. */
    private void custom(String name, int offset, int size, ByteReader r) {
        Map<String, String> fields = new LinkedHashMap<>();
        try {
            switch (name) {
                case "name" -> nameSection(r, fields);
                case "producers" -> producers(r, fields);
                case "sourceMappingURL", "external_debug_info" -> fields.put("url", r.name());
                case "target_features" -> features(r, fields);
                case "dylink.0" -> dylink(r, fields);
                default -> {
                    // Other custom sections have no parsed fields.
                }
            }
        } catch (ParseException e) {
            fail("custom section " + name + ": " + e.getMessage());
        }
        module.customSections.add(new CustomSection(name, offset, size, fields));
    }

    /** Reads module and function names. */
    private void nameSection(ByteReader r, Map<String, String> fields) {
        while (r.remaining() > 0) {
            int id = r.u8();
            long size = r.u32();
            int start = r.skip(size);
            ByteReader sub = new ByteReader(data, start, start + (int) size);
            if (id == 0) {
                fields.put("moduleName", sub.name());
            } else if (id == 1) {
                int n = count(sub, MAX_ITEMS);
                for (int i = 0; i < n; i++) {
                    checkTime();
                    int index = (int) Math.min(sub.u32(), Integer.MAX_VALUE);
                    long len = sub.u32();
                    int at = sub.skip(len);
                    String value =
                            new String(data, at, (int) len, java.nio.charset.StandardCharsets.UTF_8);
                    module.functionNames.put(index, value);
                    module.nameEntries.add(new WasmModule.Name(value, at, (int) len));
                }
                fields.put("functionNames", Integer.toString(n));
            }
        }
    }

    /** Reads the tools that made the module. */
    private void producers(ByteReader r, Map<String, String> fields) {
        int n = count(r, 100);
        for (int i = 0; i < n; i++) {
            String field = r.name();
            int values = count(r, 1_000);
            for (int j = 0; j < values; j++) {
                checkTime();
                String name = r.name();
                fields.put(field + "." + name, r.name());
            }
        }
    }

    /** Reads the target features. */
    private void features(ByteReader r, Map<String, String> fields) {
        int n = count(r, 1_000);
        StringBuilder text = new StringBuilder();
        for (int i = 0; i < n; i++) {
            char prefix = (char) r.u8();
            if (i > 0) {
                text.append(", ");
            }
            text.append(prefix).append(r.name());
        }
        fields.put("features", text.toString());
    }

    /** Reads the dynamic link data. */
    private void dylink(ByteReader r, Map<String, String> fields) {
        while (r.remaining() > 0) {
            int id = r.u8();
            long size = r.u32();
            int start = r.skip(size);
            ByteReader sub = new ByteReader(data, start, start + (int) size);
            if (id == 1) {
                fields.put("memorySize", Long.toString(sub.u32()));
                fields.put("memoryAlignment", Long.toString(sub.u32()));
                fields.put("tableSize", Long.toString(sub.u32()));
                fields.put("tableAlignment", Long.toString(sub.u32()));
            } else if (id == 2) {
                int n = count(sub, 1_000);
                List<String> needed = new ArrayList<>();
                for (int i = 0; i < n; i++) {
                    needed.add(sub.name());
                }
                fields.put("needed", String.join(", ", needed));
            }
        }
    }

    /** Adds defined functions after the imports, then fills export names and signatures. */
    private void finishFunctions() {
        module.functionTypes.addAll(definedTypes);
        if (definedTypes.size() != module.bodies.size()) {
            warn("function and code section counts differ");
            module.partial = true;
        }
        Map<Integer, String> fromExports = new HashMap<>();
        for (int i = 0; i < module.exports.size(); i++) {
            WasmExport e = module.exports.get(i);
            if (!"func".equals(e.kind())) {
                continue;
            }
            fromExports.putIfAbsent(e.index(), e.name());
            WasmModule.FuncType type = module.typeOfFunction(e.index());
            if (type != null) {
                module.exports.set(
                        i, new WasmExport(e.name(), e.kind(), type.signature(), e.index()));
            }
        }
        // A name from the name section or an import stays. An export name fills the gaps.
        fromExports.forEach(module.functionNames::putIfAbsent);
    }

    /** Adds a warning, up to the limit. */
    private void warn(String message) {
        if (module.warnings.size() < MAX_WARNINGS) {
            module.warnings.add(message);
        }
    }

    /** Marks the module as partial. */
    private void fail(String message) {
        module.partial = true;
        warn(message);
    }
}
