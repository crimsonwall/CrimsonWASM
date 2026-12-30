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
package com.crimsonwall.crimsonwasm.wat;

import com.crimsonwall.crimsonwasm.model.WasmExport;
import com.crimsonwall.crimsonwasm.model.WasmImport;
import com.crimsonwall.crimsonwasm.parser.ByteReader;
import com.crimsonwall.crimsonwasm.parser.Deadline;
import com.crimsonwall.crimsonwasm.parser.ParseException;
import com.crimsonwall.crimsonwasm.parser.WasmModule;
import java.util.List;

/**
 * Writes WAT text for reading. Each instruction line ends with ";; @0x........", the file offset.
 * A call line shows the target as "call $name (;index;)".
 */
public final class WatPrinter {

    private static final int MAX_NAME = 128;
    private static final int MAX_INDENT = 32;

    private final byte[] data;
    private final WasmModule module;
    private final Deadline deadline;
    private final int maxChars;
    private final StringBuilder out = new StringBuilder();

    /**
     * Makes a printer.
     *
     * @param data the module bytes
     * @param module the parsed module
     * @param deadline the time budget
     * @param maxChars the largest output size
     */
    public WatPrinter(byte[] data, WasmModule module, Deadline deadline, int maxChars) {
        this.data = data;
        this.module = module;
        this.deadline = deadline;
        this.maxChars = maxChars;
    }

    /**
     * Cleans a name for use in WAT text.
     *
     * @param name the raw name
     * @return the safe name
     */
    public static String identifier(String name) {
        int length = Math.min(name.length(), MAX_NAME);
        StringBuilder sb = new StringBuilder(length);
        for (int i = 0; i < length; i++) {
            char c = name.charAt(i);
            sb.append(c > 0x20 && c < 0x7F && "\"(),;[]{}".indexOf(c) < 0 ? c : '_');
        }
        return sb.length() == 0 ? "_" : sb.toString();
    }

    /**
     * Writes one function.
     *
     * @param index the function index
     * @return the WAT text, or a note
     */
    public String function(int index) {
        int local = index - module.importedFunctions;
        if (index >= 0 && local < 0) {
            WasmModule.FuncType type = module.typeOfFunction(index);
            return ";; function " + index + " $" + identifier(module.functionName(index))
                    + " is imported and has no body"
                    + (type == null ? "" : "\n;; type " + type.signature()) + "\n";
        }
        if (local < 0 || local >= module.bodies.size()) {
            return ";; function " + index + " does not exist\n";
        }
        write(index, "");
        return out.toString();
    }

    /**
     * Writes the whole module: imports, exports and all functions.
     *
     * @return the WAT text
     */
    public String module() {
        out.append("(module\n");
        for (WasmImport i : module.imports) {
            if (out.length() > maxChars) {
                break;
            }
            out.append("  (import \"").append(identifier(i.module())).append("\" \"")
                    .append(identifier(i.name())).append("\" (").append(i.kind()).append(' ')
                    .append(i.signature()).append("))\n");
        }
        for (int i = 0; i < module.bodies.size(); i++) {
            if (out.length() > maxChars || deadline.expired()) {
                out.append("  ;; output is not complete: limit reached\n");
                break;
            }
            write(module.importedFunctions + i, "  ");
        }
        for (WasmExport e : module.exports) {
            if (out.length() > maxChars) {
                break;
            }
            out.append("  (export \"").append(identifier(e.name())).append("\" (")
                    .append(e.kind()).append(' ').append(e.index()).append("))\n");
        }
        return out.append(")\n").toString();
    }

    /** Writes one function. */
    private void write(int index, String margin) {
        WasmModule.Body body = module.bodies.get(index - module.importedFunctions);
        out.append(margin).append("(func $").append(identifier(module.functionName(index)))
                .append(" (;").append(index).append(";)");
        WasmModule.FuncType type = module.typeOfFunction(index);
        if (type != null) {
            out.append(" (type ").append(module.functionTypes.get(index)).append(')');
            if (!type.params().isEmpty()) {
                out.append(" (param ").append(String.join(" ", type.params())).append(')');
            }
            if (!type.results().isEmpty()) {
                out.append(" (result ").append(String.join(" ", type.results())).append(')');
            }
        }
        out.append(" ;; @").append(FunctionDecoder.hex(body.offset())).append('\n');
        ByteReader reader = new ByteReader(data, body.offset(), body.offset() + body.size());
        String note;
        try {
            List<FunctionDecoder.Local> locals = FunctionDecoder.locals(reader);
            for (FunctionDecoder.Local l : locals) {
                if (out.length() > maxChars) {
                    break;
                }
                out.append(margin).append("  (local");
                // A very large group is shown as a count.
                if (l.count() > 16) {
                    out.append(' ').append(l.type()).append(" (;x").append(l.count()).append(";)");
                } else {
                    for (int i = 0; i < l.count(); i++) {
                        out.append(' ').append(l.type());
                    }
                }
                out.append(")\n");
            }
            note = FunctionDecoder.decode(data, reader, deadline, i -> line(i, margin));
        } catch (ParseException e) {
            note = "cannot read the local declarations: " + e.getMessage();
        }
        if (note != null) {
            out.append(margin).append("  ;; ").append(note).append('\n');
        }
        out.append(margin).append(")\n");
    }

    /** Writes one instruction. Returns false at the size limit. */
    private boolean line(FunctionDecoder.Instruction i, String margin) {
        // The final end closes the function, so the closing bracket replaces it.
        if (i.depth() < 0 && "end".equals(i.name())) {
            return out.length() <= maxChars;
        }
        out.append(margin).append("  ");
        for (int n = Math.min(i.depth(), MAX_INDENT); n > 0; n--) {
            out.append("  ");
        }
        out.append(i.name());
        if (i.callTarget() >= 0 && i.callTarget() < module.functionTypes.size()) {
            int target = (int) i.callTarget();
            out.append(" $").append(identifier(module.functionName(target)))
                    .append(" (;").append(target).append(";)");
        } else if (!i.immediate().isEmpty()) {
            out.append(' ').append(i.immediate());
        }
        out.append(" ;; @").append(FunctionDecoder.hex(i.offset())).append('\n');
        return out.length() <= maxChars;
    }
}
