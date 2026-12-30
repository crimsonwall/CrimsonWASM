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

/**
 * Settings for one analysis run. Use {@link #defaults()} for the normal values. All limits guard
 * against hostile input.
 */
public record AnalysisOptions(
        int minStringLength,
        boolean includeCodeStrings,
        int maxStrings,
        long timeBudgetMillis,
        long maxModuleBytes) {

    /** Returns the normal settings from the development plan. */
    public static AnalysisOptions defaults() {
        return new AnalysisOptions(6, false, 200_000, 30_000L, 64L * 1024 * 1024);
    }
}
