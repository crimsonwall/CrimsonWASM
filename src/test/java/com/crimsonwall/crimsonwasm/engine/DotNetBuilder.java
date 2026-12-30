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

import java.nio.charset.StandardCharsets;

/** Makes a small .NET assembly, as a PE DLL or as a Webcil module. */
final class DotNetBuilder {

    static final int RVA = 0x2000;
    private static final int CLI_SIZE = 72;

    /** Pads a stream to four bytes. */
    private static byte[] pad4(ModuleBuilder.Buf b) {
        while (b.size() % 4 != 0) {
            b.b(0);
        }
        return b.bytes();
    }

    /** Makes the section content: the CLI header and then the metadata. */
    static byte[] section(String userString) {
        ModuleBuilder.Buf strings = buf().b(0);
        int module = add(strings, "crimson.dll");
        int assembly = add(strings, "crimson-app");
        int reference = add(strings, "System.Runtime");
        int attribute = add(strings, "TargetFrameworkAttribute");
        int namespace = add(strings, "System.Runtime.Versioning");
        int ctor = add(strings, ".ctor");

        byte[] text = userString.getBytes(StandardCharsets.UTF_16LE);
        ModuleBuilder.Buf us = buf().b(0);
        // A compressed length with two bytes for long strings.
        if (text.length + 1 < 0x80) {
            us.b(text.length + 1);
        } else {
            us.b(0x80 | (text.length + 1) >> 8, (text.length + 1) & 0xFF);
        }
        us.raw(text).b(0);

        String framework = ".NETCoreApp,Version=v8.0";
        ModuleBuilder.Buf blob = buf().b(0);
        int value = blob.size();
        blob.b(framework.length() + 5, 1, 0, framework.length())
                .raw(framework.getBytes(StandardCharsets.UTF_8))
                .b(0, 0);

        ModuleBuilder.Buf tables = buf().le32(0).b(2, 0, 0, 1);
        long valid = 1L | 1L << 1 | 1L << 0x0A | 1L << 0x0C | 1L << 0x20 | 1L << 0x23;
        tables.le32(valid & 0xFFFFFFFFL).le32(valid >>> 32).le32(0).le32(0);
        for (int i = 0; i < 6; i++) {
            tables.le32(1);
        }
        // Module, TypeRef, MemberRef and CustomAttribute rows.
        tables.le16(0).le16(module).le16(0).le16(0).le16(0);
        tables.le16(0).le16(attribute).le16(namespace);
        tables.le16(1 << 3 | 1).le16(ctor).le16(0);
        tables.le16(1 << 5 | 14).le16(1 << 3 | 3).le16(value);
        // Assembly row, version 1.2.3.4.
        tables.le32(0x8004).le16(1).le16(2).le16(3).le16(4).le32(0).le16(0).le16(assembly).le16(0);
        // AssemblyRef row, version 8.0.0.0.
        tables.le16(8).le16(0).le16(0).le16(0).le32(0).le16(0).le16(reference).le16(0).le16(0);

        String[] names = {"#~", "#Strings", "#US", "#Blob"};
        byte[][] streams = {pad4(tables), pad4(strings), pad4(us), pad4(blob)};
        ModuleBuilder.Buf root = buf().le32(0x424A5342L).le16(1).le16(1).le32(0).le32(12)
                .raw("v4.0.30319\0\0".getBytes(StandardCharsets.US_ASCII))
                .le16(0).le16(streams.length);
        int offset = root.size();
        for (String name : names) {
            offset += 8 + (name.length() + 4) / 4 * 4;
        }
        for (int i = 0; i < names.length; i++) {
            root.le32(offset).le32(streams[i].length);
            root.raw(names[i].getBytes(StandardCharsets.US_ASCII));
            for (int n = names[i].length(); n < (names[i].length() + 4) / 4 * 4; n++) {
                root.b(0);
            }
            offset += streams[i].length;
        }
        for (byte[] stream : streams) {
            root.raw(stream);
        }
        ModuleBuilder.Buf out = buf().le32(CLI_SIZE).le16(2).le16(5)
                .le32(RVA + CLI_SIZE).le32(root.size());
        out.raw(new byte[CLI_SIZE - out.size()]);
        return out.raw(root.bytes()).bytes();
    }

    /** Adds a name to the string heap. */
    private static int add(ModuleBuilder.Buf strings, String text) {
        int at = strings.size();
        strings.raw(text.getBytes(StandardCharsets.UTF_8)).b(0);
        return at;
    }

    /** Makes a PE32 file. */
    static byte[] pe(String userString, int characteristics, boolean cli) {
        byte[] content = section(userString);
        ModuleBuilder.Buf b = buf().b('M', 'Z').raw(new byte[58]).le32(0x80);
        b.raw(new byte[0x80 - b.size()]);
        b.le32(0x4550).le16(0x14C).le16(1).le32(0).le32(0).le32(0).le16(224).le16(characteristics);
        int optional = b.size();
        b.le16(0x10B).raw(new byte[90]).le32(16);
        b.raw(new byte[14 * 8]).le32(cli ? RVA : 0).le32(cli ? CLI_SIZE : 0);
        b.raw(new byte[224 - (b.size() - optional)]);
        b.raw(".text\0\0\0".getBytes(StandardCharsets.US_ASCII));
        b.le32(content.length).le32(RVA).le32(content.length).le32(0x200).raw(new byte[16]);
        b.raw(new byte[0x200 - b.size()]);
        return b.raw(content).bytes();
    }

    /** Makes a .NET DLL. */
    static byte[] dll(String userString) {
        return pe(userString, 0x2102, true);
    }

    /** Makes the Webcil payload. */
    static byte[] payload(String userString, int major) {
        byte[] content = section(userString);
        return buf().raw("WbIL".getBytes(StandardCharsets.US_ASCII))
                .le16(major).le16(0).le16(1).le16(0)
                .le32(RVA).le32(CLI_SIZE).le32(0).le32(0)
                .le32(content.length).le32(RVA).le32(content.length).le32(28 + 16)
                .raw(content).bytes();
    }

    /** Makes the WebAssembly wrapper around a payload. */
    static byte[] wrapper(byte[] payload, long declaredSize, int version) {
        ModuleBuilder m = new ModuleBuilder();
        m.section(6, buf().u(1).b(0x7F, 0, 0x41, version, 0x0B));
        m.section(7, buf().u(1).name("webcilVersion").b(3).u(0));
        return m.data(buf().le32(declaredSize).bytes(), payload).build();
    }
}
