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

import com.crimsonwall.crimsonwasm.parser.ByteReader;
import com.crimsonwall.crimsonwasm.parser.Deadline;
import com.crimsonwall.crimsonwasm.parser.ParseException;
import java.util.ArrayList;
import java.util.List;

/** Decodes the body of one function. It does not use recursion. */
public final class FunctionDecoder {

    private static final int MAX_LOCAL_GROUPS = 100_000;
    private static final int MAX_LABELS = 100_000;

    /** A group of local variables with one type. */
    public record Local(long count, String type) {}

    /**
     * One instruction.
     *
     * @param offset the file offset of the opcode
     * @param name the text name
     * @param immediate the immediate text, may be empty
     * @param depth the block depth for the indent, -1 for the final end
     * @param callTarget the target function index, or -1
     */
    public record Instruction(
            int offset, String name, String immediate, int depth, long callTarget) {}

    /** Receives the decoded parts. Return false to stop. */
    public interface Sink {
        /**
         * Takes one instruction.
         *
         * @param instruction the instruction
         * @return false to stop the decoder
         */
        boolean instruction(Instruction instruction);
    }

    /** This class has static methods only. */
    private FunctionDecoder() {}

    /**
     * Reads the local declarations.
     *
     * @param r a reader at the start of the body
     * @return the local groups
     */
    public static List<Local> locals(ByteReader r) {
        int n = r.count(MAX_LOCAL_GROUPS);
        List<Local> list = new ArrayList<>(n);
        for (int i = 0; i < n; i++) {
            long count = r.u32();
            list.add(new Local(count, com.crimsonwall.crimsonwasm.parser.WasmParser.valueType(r)));
        }
        return list;
    }

    /**
     * Decodes instructions until the final end.
     *
     * @param data the module bytes
     * @param r a reader after the local declarations
     * @param deadline the time budget
     * @param sink the receiver
     * @return null when complete, else a note that explains the stop
     */
    public static String decode(byte[] data, ByteReader r, Deadline deadline, Sink sink) {
        int depth = 0;
        int count = 0;
        while (r.remaining() > 0) {
            if ((count++ & 1023) == 0 && deadline.expired()) {
                return "time budget ended at offset " + hex(r.position());
            }
            int offset = r.position();
            try {
                int first = r.u8();
                OpcodeTable.Op op;
                if (first == 0xFC || first == 0xFD || first == 0xFE) {
                    op = OpcodeTable.find(first, r.u32());
                } else {
                    op = OpcodeTable.find(0, first);
                }
                if (op == null) {
                    return "unknown instruction at offset " + hex(offset) + ": "
                            + rawBytes(data, offset, offset + r.remaining() + 1);
                }
                long[] target = {-1};
                String immediate = immediate(op, r, target);
                String name = op.name();
                int shown = depth;
                boolean last = false;
                switch (name) {
                    case "block", "loop", "if", "try", "try_table" -> depth++;
                    case "else", "catch", "catch_all" -> shown = Math.max(0, depth - 1);
                    case "end", "delegate" -> {
                        if (depth == 0) {
                            last = true;
                            shown = -1;
                        } else {
                            depth--;
                            shown = depth;
                        }
                    }
                    default -> {
                        // Other instructions do not change the depth.
                    }
                }
                if (!sink.instruction(
                        new Instruction(offset, name, immediate, shown, target[0]))) {
                    return "output limit reached at offset " + hex(offset);
                }
                if (last) {
                    return r.remaining() == 0 ? null : "extra bytes after the final end";
                }
            } catch (ParseException e) {
                return "cannot decode the instruction at offset " + hex(offset) + ": "
                        + rawBytes(data, offset, r.position() + r.remaining());
            }
        }
        return "the function ends without a final end";
    }

    /**
     * Formats an offset.
     *
     * @param offset the value
     * @return the hex text
     */
    public static String hex(long offset) {
        return String.format("0x%08x", offset);
    }

    /** Shows bytes that the decoder cannot read. */
    private static String rawBytes(byte[] data, int from, int to) {
        StringBuilder sb = new StringBuilder("raw bytes");
        int end = Math.min(Math.min(to, data.length), from + 16);
        for (int i = from; i < end; i++) {
            sb.append(String.format(" %02x", data[i] & 0xFF));
        }
        return sb.toString();
    }

    /** Reads a block type. */
    private static String blockType(ByteReader r) {
        int b = r.peek();
        if (b == 0x40) {
            r.u8();
            return "";
        }
        // A negative one-byte number is a value type.
        if ((b & 0xC0) == 0x40) {
            return "(result " + com.crimsonwall.crimsonwasm.parser.WasmParser.valueType(r) + ")";
        }
        return "(type " + r.signed(33) + ")";
    }

    /** Reads a memory argument. */
    private static String memarg(ByteReader r) {
        long align = r.u32();
        String memory = "";
        if ((align & 0x40) != 0) {
            memory = r.u32() + " ";
            align &= ~0x40L;
        }
        long offset = r.u64();
        String text = memory;
        if (offset != 0) {
            text += "offset=" + Long.toUnsignedString(offset) + " ";
        }
        return text + "align=" + (align < 32 ? Long.toString(1L << align) : "2^" + align);
    }

    /** Formats a float constant. */
    private static String floating(double value) {
        if (Double.isNaN(value)) {
            return "nan";
        }
        if (Double.isInfinite(value)) {
            return value > 0 ? "inf" : "-inf";
        }
        return Double.toString(value);
    }

    /** Reads a 128-bit constant. */
    private static String bytes16(ByteReader r) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < 16; i++) {
            sb.append(i == 0 ? "" : " ").append(r.u8());
        }
        return sb.toString();
    }

    /** Reads the immediate values of one instruction. */
    private static String immediate(OpcodeTable.Op op, ByteReader r, long[] target) {
        switch (op.immediate()) {
            case "":
                return "";
            case "block":
                return blockType(r);
            case "label", "local", "global", "table", "tag", "type", "data", "elem":
                return Long.toString(r.u32());
            case "func":
                target[0] = r.u32();
                return Long.toString(target[0]);
            case "memory":
                {
                    long index = r.u32();
                    return index == 0 ? "" : Long.toString(index);
                }
            case "brtable":
                {
                    int n = r.count(MAX_LABELS);
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i <= n; i++) {
                        sb.append(i == 0 ? "" : " ").append(r.u32());
                    }
                    return sb.toString();
                }
            case "callind":
                {
                    long type = r.u32();
                    long table = r.u32();
                    return (table == 0 ? "" : table + " ") + "(type " + type + ")";
                }
            case "memarg":
                return memarg(r);
            case "memarg_lane":
                {
                    String arg = memarg(r);
                    return arg + " " + r.u8();
                }
            case "i32":
                return Long.toString(r.signed(32));
            case "i64":
                return Long.toString(r.signed(64));
            case "f32":
                return floating(Float.intBitsToFloat((int) r.le32()));
            case "f64":
                return floating(Double.longBitsToDouble(r.le64()));
            case "types":
                {
                    int n = r.count(1_000);
                    StringBuilder sb = new StringBuilder("(result");
                    for (int i = 0; i < n; i++) {
                        sb.append(' ')
                                .append(com.crimsonwall.crimsonwasm.parser.WasmParser.valueType(r));
                    }
                    return sb.append(')').toString();
                }
            case "heap":
                return com.crimsonwall.crimsonwasm.parser.WasmParser.heapType(r);
            case "dataidx_mem", "mem_mem", "table_table", "elem_table":
                {
                    long a = r.u32();
                    long b = r.u32();
                    return a + " " + b;
                }
            case "v128":
                return "i8x16 " + bytes16(r);
            case "shuffle":
                return bytes16(r);
            case "lane":
                return Integer.toString(r.u8());
            case "fence":
                r.u8();
                return "";
            case "trytable":
                {
                    StringBuilder sb = new StringBuilder(blockType(r));
                    String[] kinds = {"catch", "catch_ref", "catch_all", "catch_all_ref"};
                    int n = r.count(MAX_LABELS);
                    for (int i = 0; i < n; i++) {
                        int kind = r.u8();
                        if (kind >= kinds.length) {
                            throw r.error("unknown catch kind");
                        }
                        sb.append(" (").append(kinds[kind]);
                        if (kind < 2) {
                            sb.append(' ').append(r.u32());
                        }
                        sb.append(' ').append(r.u32()).append(')');
                    }
                    return sb.toString().trim();
                }
            default:
                throw r.error("unknown immediate kind");
        }
    }
}
