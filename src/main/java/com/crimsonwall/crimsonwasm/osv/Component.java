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
package com.crimsonwall.crimsonwasm.osv;

/**
 * One component to check. The name and ecosystem follow the OSV format. The offset points into the
 * module bytes, so a finding can show the location. The offset is -1 when there is none.
 */
public record Component(String name, String ecosystem, String version, long offset) {

    /** Returns the cache key for this component. */
    public String key() {
        return ecosystem + "|" + name + "|" + version;
    }
}
