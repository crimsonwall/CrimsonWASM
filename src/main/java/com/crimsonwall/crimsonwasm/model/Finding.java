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
package com.crimsonwall.crimsonwasm.model;

/**
 * One finding in a module. The evidence is already masked for a secret. The offset and length
 * point into the module bytes, so the UI can show the bytes. They are -1 when there is no range.
 */
public record Finding(
        String ruleId,
        FindingCategory category,
        Severity severity,
        String title,
        String maskedEvidence,
        long offset,
        int length,
        String detail) {}
