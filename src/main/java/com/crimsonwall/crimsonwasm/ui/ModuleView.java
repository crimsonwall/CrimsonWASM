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

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.store.Masker;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.util.List;

/**
 * All data of the selected module. A background thread builds it. Result and data are null when the
 * module bytes are not available.
 */
record ModuleView(
        ModuleEntry entry,
        AnalysisResult result,
        byte[] data,
        Masker masker,
        boolean reveal,
        List<ModuleEntry> others,
        AnalysisResult previous,
        Masker previousMasker) {

    /** Makes a view that uses one masker for both results. */
    ModuleView(
            ModuleEntry entry,
            AnalysisResult result,
            byte[] data,
            Masker masker,
            boolean reveal,
            List<ModuleEntry> others,
            AnalysisResult previous) {
        this(entry, result, data, masker, reveal, others, previous, masker);
    }

    /** Returns the text, masked unless the user asked to see secrets. */
    String shown(String text) {
        return reveal ? text : masker.mask(text);
    }
}
