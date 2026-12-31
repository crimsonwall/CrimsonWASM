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
package com.crimsonwall.crimsonwasm.integration;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;

import com.crimsonwall.crimsonwasm.Fixtures;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.WasmString;
import com.crimsonwall.crimsonwasm.store.Masker;
import java.util.List;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;

/** A search that ends early must not report "no match". */
class WasmHttpSearcherTest {

    @Test
    void anEndedSearchGivesNoAnswer() {
        AnalysisResult result =
                Fixtures.result(
                        new byte[8],
                        List.of(new WasmString("crimson-text", 0, "data", "ascii")),
                        List.of());
        Masker masker = new Masker(List.of(), null);
        Pattern pattern = Pattern.compile("crimson");
        assertNull(WasmHttpSearcher.matches(pattern, result, masker, 0));
        assertEquals(
                List.of("crimson"),
                WasmHttpSearcher.matches(pattern, result, masker, Long.MAX_VALUE));
    }
}
