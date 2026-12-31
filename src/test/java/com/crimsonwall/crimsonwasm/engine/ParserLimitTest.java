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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.parser.Deadline;
import com.crimsonwall.crimsonwasm.parser.WasmModule;
import com.crimsonwall.crimsonwasm.parser.WasmParser;
import org.junit.jupiter.api.Test;

/** A module must not fill the heap with repeated or very large lists. */
class ParserLimitTest {

    private static ModuleBuilder.Buf types(int count) {
        ModuleBuilder.Buf content = ModuleBuilder.buf().u(count);
        for (int i = 0; i < count; i++) {
            content.b(0x60, 0, 0);
        }
        return content;
    }

    @Test
    void readsEachStandardSectionOneTime() {
        ModuleBuilder builder = new ModuleBuilder();
        for (int i = 0; i < 5; i++) {
            builder.section(1, types(10));
        }
        WasmModule module = WasmParser.parse(builder.build(), new Deadline(10_000));
        assertEquals(10, module.types.size());
        assertTrue(module.partial);
    }

    @Test
    void limitsTheItemsOfAllSections() {
        // Each list is below the limit of one section, but the sum is too large.
        ModuleBuilder.Buf functions = ModuleBuilder.buf().u(900_000);
        ModuleBuilder.Buf code = ModuleBuilder.buf().u(900_000);
        for (int i = 0; i < 900_000; i++) {
            functions.u(0);
            code.u(0);
        }
        byte[] data =
                new ModuleBuilder()
                        .section(1, types(900_000))
                        .section(3, functions)
                        .section(10, code)
                        .build();
        WasmModule module = WasmParser.parse(data, new Deadline(30_000));
        assertTrue(module.types.size() + module.bodies.size() <= 2_000_000);
        assertTrue(module.partial);
    }
}
