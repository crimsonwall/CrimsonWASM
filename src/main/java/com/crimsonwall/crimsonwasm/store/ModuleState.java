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

/** The state of one inventory entry. */
public enum ModuleState {
    /** The engine analysed the module. */
    ANALYSED,
    /** The queue was full, or the analysis did not run. */
    NOT_ANALYSED,
    /** ZAP saw the URL but did not get the bytes, for example a 304 response. */
    NOT_CAPTURED,
    /** The module is larger than the size limit. */
    TOO_LARGE,
    /** The body or the analysis failed. */
    FAILED
}
