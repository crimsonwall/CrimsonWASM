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
package com.crimsonwall.crimsonwasm.store;

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import java.util.LinkedHashMap;
import java.util.Map;

/** Keeps the last few full results. Full results hold all strings, so they use much memory. */
public final class ResultCache {

    private static final int SIZE = 3;

    private final Map<String, AnalysisResult> map =
            new LinkedHashMap<>(8, 0.75f, true) {
                private static final long serialVersionUID = 1L;

                @Override
                protected boolean removeEldestEntry(Map.Entry<String, AnalysisResult> eldest) {
                    return size() > SIZE;
                }
            };

    public synchronized AnalysisResult get(String id) {
        return map.get(id);
    }

    public synchronized void put(String id, AnalysisResult result) {
        map.put(id, result);
    }

    public synchronized void clear() {
        map.clear();
    }
}
