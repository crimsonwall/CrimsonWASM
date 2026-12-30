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
package com.crimsonwall.crimsonwasm.engine;

import static com.crimsonwall.crimsonwasm.engine.ModuleBuilder.buf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.wat.OpcodeTable;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import org.junit.jupiter.api.Test;
import run.endive.wasm.Parser;

/** Tests the WAT view. */
class WatTest {

    private final WasmEngine engine = new WasmEngine();

    /** Gives valid immediate bytes for one immediate kind. */
    private static byte[] immediate(String kind) {
        ModuleBuilder.Buf b = buf();
        switch (kind) {
            case "" -> {}
            case "block" -> b.b(0x40);
            case "label", "func", "local", "global", "table", "memory", "data", "elem", "lane",
                    "fence", "tag", "type" -> b.b(0);
            case "brtable" -> b.b(1, 0, 0);
            case "callind", "dataidx_mem", "mem_mem", "elem_table", "table_table" -> b.b(0, 0);
            case "i32", "i64" -> b.b(5);
            case "f32" -> b.le32(0x3FC00000L);
            case "f64" -> b.le32(0).le32(0x3FF80000L);
            case "types" -> b.b(1, 0x7F);
            case "heap" -> b.b(0x70);
            case "v128", "shuffle" -> b.raw(new byte[16]);
            case "memarg_lane" -> b.b(0, 0, 0);
            case "trytable" -> b.b(0x40, 1, 2, 0);
            default -> throw new IllegalStateException(kind);
        }
        return b.bytes();
    }

    /** Gets the natural alignment, which atomic instructions require. */
    private static int alignment(OpcodeTable.Op op) {
        String n = op.name();
        if (op.prefix() != 0xFE) {
            return 0;
        }
        if (n.endsWith("notify") || n.endsWith("wait32")) {
            return 2;
        }
        if (n.endsWith("wait64")) {
            return 3;
        }
        String access = n.substring(n.indexOf("atomic.") + 7);
        if (access.contains("32")) {
            return 2;
        }
        if (access.contains("16")) {
            return 1;
        }
        if (access.contains("8")) {
            return 0;
        }
        return n.startsWith("i64") ? 3 : 2;
    }

    /** Makes a valid body for one instruction. */
    private static byte[] body(OpcodeTable.Op op) {
        ModuleBuilder.Buf b = buf();
        // After unreachable, a validator accepts any operand stack.
        b.b(0x00);
        if (op.name().equals("else")) {
            b.b(0x41, 1, 0x04, 0x40);
        }
        if (op.name().startsWith("catch") || op.name().equals("delegate") || op.name().equals("rethrow")) {
            b.b(0x06, 0x40);
        }
        if (op.prefix() == 0) {
            b.b(op.code());
        } else {
            b.b(op.prefix()).u(op.code());
        }
        if (op.immediate().equals("memarg")) {
            b.b(alignment(op), 0);
        } else {
            b.raw(immediate(op.immediate()));
        }
        boolean opens = List.of("block", "loop", "if", "try", "try_table").contains(op.name());
        boolean closes = op.name().equals("delegate");
        if (opens || op.name().equals("else") || op.name().startsWith("catch") || op.name().equals("rethrow")) {
            b.b(0x0B);
        }
        if (!op.name().equals("end") || closes) {
            b.b(0x00, 0x0B);
        }
        return b.bytes();
    }

    /** Makes a module that declares all index targets. */
    private static byte[] module(byte[] body) {
        ModuleBuilder m = new ModuleBuilder();
        m.section(1, buf().u(1).b(0x60, 0, 0));
        m.section(3, buf().u(1).u(0));
        // Endive validates the code, so the module declares all index targets.
        m.section(4, buf().u(1).b(0x70, 0).u(1));
        m.section(5, buf().u(1).b(3).u(1).u(1));
        m.section(13, buf().u(1).b(0).u(0));
        m.section(6, buf().u(1).b(0x7F, 1, 0x41, 0, 0x0B));
        m.section(7, buf().u(1).name("crimson").b(0).u(0));
        m.section(9, buf().u(1).u(1).b(0).u(1).u(0));
        m.section(12, buf().u(1));
        m.section(10, buf().u(1).u(body.length + 3L).u(1).u(1).b(0x7F).raw(body));
        m.section(11, buf().u(1).u(1).u(0));
        return m.build();
    }

    /** Removes the style differences of names. */
    private static String normal(String name) {
        String text = name.toUpperCase(Locale.ROOT).replace("_", "").replace(".", "");
        // Endive uses other names for some instructions.
        return text.replace("SELECTT", "SELECT").replace("DEMOTELOWF64X2", "DEMOTEF64X2")
                .replace("MEMATOMIC", "MEMORYATOMIC");
    }

    /** Gets the instruction lines as "offset name". */
    private static List<String> lines(String wat) {
        List<String> list = new ArrayList<>();
        for (String line : wat.split("\n")) {
            String text = line.trim();
            int at = text.lastIndexOf(";; @0x");
            if (at > 0 && !text.startsWith("(func")) {
                list.add(Integer.parseInt(text.substring(at + 6), 16) + " " + normal(text.substring(0, at).trim().split(" ")[0]));
            }
        }
        return list;
    }

    /** Each table entry must decode. */
    @Test
    void decodesEveryOpcode() {
        for (OpcodeTable.Op op : OpcodeTable.all()) {
            String wat = engine.functionWat(module(body(op)), 0);
            if (!op.name().equals("end")) {
                assertTrue(wat.contains(op.name()), op.name() + "\n" + wat);
            }
            assertTrue(!wat.contains("unknown") && !wat.contains("cannot") && !wat.contains("extra bytes")
                    && !wat.contains("without a final"), op.name() + "\n" + wat);
        }
    }

    /** Compares names and offsets with Endive. */
    @Test
    void agreesWithEndive() {
        List<String> skipped = new ArrayList<>();
        List<String> different = new ArrayList<>();
        for (OpcodeTable.Op op : OpcodeTable.all()) {
            byte[] data = module(body(op));
            List<String> theirs = new ArrayList<>();
            try {
                Parser.parse(data).codeSection().getFunctionBody(0).instructions()
                        .forEach(i -> theirs.add(i.address() + " " + normal(i.opcode().name())));
            } catch (RuntimeException e) {
                skipped.add(op.name() + " (" + e.getMessage() + ")");
                continue;
            }
            List<String> ours = lines(engine.functionWat(data, 0));
            // The printer shows the final end as the closing bracket.
            theirs.remove(theirs.size() - 1);
            if (!ours.equals(theirs)) {
                different.add(op.name() + " ours=" + ours + " theirs=" + theirs);
            }
        }
        System.out.println("Endive cannot read " + skipped.size() + ": " + skipped);
        assertEquals(List.of(), different);
        // Endive does not have the old exception instructions.
        assertTrue(skipped.size() < 20, skipped.toString());
    }

    /** Checks indents and operands. */
    @Test
    void showsNestingNamesAndOperands() {
        byte[] body = buf()
                .b(0x02, 0x40, 0x03, 0x7F, 0x0E, 2, 0, 1, 0, 0x0B, 0x0B)
                .b(0x41, 0x7F, 0x44).le32(0).le32(0x7FF00000L)
                .b(0x28, 2, 16, 0x10, 0, 0x0B).bytes();
        String wat = engine.functionWat(new ModuleBuilder().functions(body).build(), 0);
        assertTrue(wat.contains("  block ;;"), wat);
        // Both inner blocks keep their end line.
        assertEquals(2, wat.lines().filter(l -> l.trim().startsWith("end ;;")).count(), wat);
        assertTrue(wat.contains("    loop (result i32) ;;"), wat);
        assertTrue(wat.contains("      br_table 0 1 0 ;;"), wat);
        assertTrue(wat.contains("i32.const -1"), wat);
        assertTrue(wat.contains("f64.const inf"), wat);
        assertTrue(wat.contains("i32.load offset=16 align=4"), wat);
        assertTrue(wat.contains("call $func_0 (;0;)"), wat);
    }

    /** Other functions stay readable. */
    @Test
    void stopsOnlyTheFunctionWithAnUnknownOpcode() {
        byte[] data = new ModuleBuilder()
                .functions(new byte[] {0x01, (byte) 0xF5, 0x22, 0x0B}, new byte[] {0x01, 0x0B})
                .build();
        String bad = engine.functionWat(data, 0);
        assertTrue(bad.contains("nop"), bad);
        assertTrue(bad.contains("unknown instruction at offset 0x"), bad);
        assertTrue(bad.contains("raw bytes f5 22 0b"), bad);
        assertTrue(engine.functionWat(data, 1).contains("nop"));
        String all = engine.moduleWat(data);
        assertTrue(all.startsWith("(module") && all.contains("func_1"), all);
    }

    /** Each problem gives a note. */
    @Test
    void explainsCutImportedAndMissingFunctions() {
        byte[] cut = new ModuleBuilder().functions(new byte[] {0x41}).build();
        assertTrue(engine.functionWat(cut, 0).contains("cannot decode"));
        byte[] open = new ModuleBuilder().functions(new byte[] {0x01}).build();
        assertTrue(engine.functionWat(open, 0).contains("without a final end"));
        assertTrue(engine.functionWat(ModuleBuilder.full(), 0).contains("imported"));
        assertTrue(engine.functionWat(ModuleBuilder.full(), 99).contains("does not exist"));
        assertTrue(engine.functionWat(ModuleBuilder.full(), -1).contains("does not exist"));
        assertTrue(engine.functionWat(new byte[] {1}, 0).contains("not a WebAssembly"));
    }
}
