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

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.store.Masker;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;
import org.junit.jupiter.api.Test;

/** Tests for the export flags and the large function view. */
class ThirdReviewUiTest {

    @Test
    void eachExportKeepsItsOwnCancel() {
        ExportJobs jobs = new ExportJobs();
        AtomicBoolean first = jobs.start();
        jobs.cancelAll();
        AtomicBoolean second = jobs.start();
        assertTrue(first.get());
        assertFalse(second.get());
        jobs.end(first);
        // The second export keeps the Cancel button on.
        assertTrue(jobs.running());
        jobs.end(second);
        assertFalse(jobs.running());
    }

    @Test
    void theViewCutsBeforeTheMaskStep() {
        String wat = "i32.const 1\n".repeat(500_000);
        int[] masked = new int[1];
        String shown =
                FunctionsTab.forDisplay(
                        wat,
                        text -> {
                            masked[0] = text.length();
                            return new Masker(List.of(), null).mask(text);
                        });
        assertTrue(masked[0] < wat.length() / 2);
        assertTrue(shown.contains("The view is not complete"));
    }
}
