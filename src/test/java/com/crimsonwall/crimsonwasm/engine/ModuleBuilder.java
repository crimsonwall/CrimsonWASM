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

import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;

/** Makes small WebAssembly modules for tests. */
final class ModuleBuilder {

    /** A growing byte buffer with WebAssembly number formats. */
    static final class Buf {
        private final ByteArrayOutputStream out = new ByteArrayOutputStream();

        /** Adds bytes. */
        Buf b(int... values) {
            for (int v : values) {
                out.write(v);
            }
            return this;
        }

        /** Adds a byte array. */
        Buf raw(byte[] bytes) {
            out.writeBytes(bytes);
            return this;
        }

        /** Adds an unsigned LEB128 number. */
        Buf u(long value) {
            long v = value;
            do {
                int part = (int) (v & 0x7F);
                v >>>= 7;
                out.write(v != 0 ? part | 0x80 : part);
            } while (v != 0);
            return this;
        }

        /** Adds a 16-bit number. */
        Buf le16(int v) {
            return b(v & 0xFF, v >> 8 & 0xFF);
        }

        /** Adds a 32-bit number. */
        Buf le32(long v) {
            return le16((int) v & 0xFFFF).le16((int) (v >> 16) & 0xFFFF);
        }

        /** Adds a name with a length. */
        Buf name(String text) {
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            return u(bytes.length).raw(bytes);
        }

        /** Gets the byte count. */
        int size() {
            return out.size();
        }

        /** Gets the bytes. */
        byte[] bytes() {
            return out.toByteArray();
        }
    }

    private final Buf out = new Buf().b(0, 'a', 's', 'm', 1, 0, 0, 0);

    /** Makes an empty buffer. */
    static Buf buf() {
        return new Buf();
    }

    /** Adds one section. */
    ModuleBuilder section(int id, Buf content) {
        out.b(id).u(content.size()).raw(content.bytes());
        return this;
    }

    /** Adds one custom section. */
    ModuleBuilder custom(String name, byte[] content) {
        return section(0, buf().name(name).raw(content));
    }

    /** Adds passive data segments. */
    ModuleBuilder data(byte[]... segments) {
        Buf content = buf().u(segments.length);
        for (byte[] s : segments) {
            content.u(1).u(s.length).raw(s);
        }
        return section(11, content);
    }

    /** Adds one type, () to (), and one function for each body. */
    ModuleBuilder functions(byte[]... instructions) {
        section(1, buf().u(1).b(0x60, 0, 0));
        Buf functions = buf().u(instructions.length);
        Buf code = buf().u(instructions.length);
        for (byte[] body : instructions) {
            functions.u(0);
            code.u(body.length + 1L).u(0).raw(body);
        }
        section(3, functions);
        return section(10, code);
    }

    /** Gets the module bytes. */
    byte[] build() {
        return out.bytes();
    }

    /** Makes a module with one data segment that holds the text. */
    static byte[] withText(String text) {
        return new ModuleBuilder().data(text.getBytes(StandardCharsets.UTF_8)).build();
    }

    /** Makes a module that has all section types. */
    static byte[] full() {
        ModuleBuilder m = new ModuleBuilder();
        // Type 0 is (i32, i32) -> i32. Type 1 is () -> ().
        m.section(1, buf().u(2).b(0x60, 2, 0x7F, 0x7F, 1, 0x7F).b(0x60, 0, 0));
        m.section(
                2,
                buf().u(4)
                        .name("env").name("crimson_log").b(0).u(1)
                        .name("env").name("table").b(1, 0x70, 0).u(1)
                        .name("env").name("memory").b(2, 1).u(2).u(10)
                        .name("env").name("stack").b(3, 0x7F, 1));
        m.section(3, buf().u(2).u(0).u(1));
        m.section(4, buf().u(1).b(0x70, 0).u(5));
        m.section(5, buf().u(1).b(0).u(1));
        m.section(6, buf().u(1).b(0x7F, 0, 0x41, 7, 0x0B));
        m.section(
                7,
                buf().u(3).name("crimson_add").b(0).u(1)
                        .name("memory").b(2).u(0)
                        .name("counter").b(3).u(1));
        m.section(8, buf().u(2));
        m.section(9, buf().u(1).u(0).b(0x41, 0, 0x0B).u(1).u(1));
        m.section(12, buf().u(2));
        byte[] add = buf().u(1).u(2).b(0x7E).b(0x20, 0, 0x20, 1, 0x6A, 0x0B).bytes();
        byte[] run = buf().u(0).b(0x10, 0, 0x0B).bytes();
        m.section(10, buf().u(2).u(add.length).raw(add).u(run.length).raw(run));
        byte[] text = "CW-data-string".getBytes(StandardCharsets.US_ASCII);
        m.section(
                11,
                buf().u(2)
                        .u(0).b(0x41).u(16).b(0x0B).u(text.length).raw(text)
                        .u(1).u(3).b(1, 2, 3));
        m.section(13, buf().u(1).b(0).u(1));
        Buf names =
                buf().b(0).u(12).name("crimson-mod")
                        .b(1).u(14).u(1).u(2).name("crimson_run");
        m.custom("name", names.bytes());
        m.custom(
                "producers",
                buf().u(2)
                        .name("language").u(1).name("Rust").name("2021")
                        .name("processed-by").u(2)
                        .name("rustc").name("1.69.0 (abc 2023-01-01)")
                        .name("walrus").name("0.19.0")
                        .bytes());
        m.custom("target_features", buf().u(2).b('+').name("atomics").b('-').name("simd").bytes());
        m.custom("sourceMappingURL", buf().name("https://crimsonwall.com/app.wasm.map").bytes());
        m.custom("external_debug_info", buf().name("crimson-app.debug.wasm").bytes());
        m.custom("dylink.0", buf().b(1).u(4).u(8).u(2).u(1).u(0).b(2).u(9).u(1).name("crimson").bytes());
        m.custom(".debug_info", new byte[] {1, 2, 3, 4});
        return m.build();
    }
}
