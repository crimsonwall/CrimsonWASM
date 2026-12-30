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

import com.crimsonwall.crimsonwasm.util.Json;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** The instruction table from opcodes.json. */
public final class OpcodeTable {

    /** One instruction. The prefix is 0 for one-byte opcodes. */
    public record Op(int prefix, int code, String name, String immediate) {}

    private static final Map<Integer, Op> OPS = load();

    /** This class has static methods only. */
    private OpcodeTable() {}

    /** Reads opcodes.json. */
    private static Map<Integer, Op> load() {
        Map<Integer, Op> map = new HashMap<>();
        Map<?, ?> root = (Map<?, ?>) Json.resource("opcodes.json");
        for (Map.Entry<?, ?> table : root.entrySet()) {
            int prefix = Integer.parseInt((String) table.getKey(), 16);
            for (Object row : (List<?>) table.getValue()) {
                List<?> r = (List<?>) row;
                int code = ((Double) r.get(0)).intValue();
                Op op = new Op(prefix, code, (String) r.get(1), (String) r.get(2));
                map.put(key(prefix, code), op);
            }
        }
        return map;
    }

    /** Joins the prefix and the code. */
    private static int key(int prefix, int code) {
        return prefix << 16 | code;
    }

    /**
     * Finds an instruction.
     *
     * @param prefix 0, 0xFC, 0xFD or 0xFE
     * @param code the opcode number
     * @return the instruction, or null when unknown
     */
    public static Op find(int prefix, long code) {
        return code < 0 || code > 0xFFFF ? null : OPS.get(key(prefix, (int) code));
    }

    /**
     * Gets all instructions.
     *
     * @return a copy of the list
     */
    public static List<Op> all() {
        return new ArrayList<>(OPS.values());
    }
}
