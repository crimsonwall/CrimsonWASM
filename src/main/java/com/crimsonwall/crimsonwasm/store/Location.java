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

/** One place where ZAP saw a module. History id 0 means that there is no history record. */
public record Location(
        String url,
        String method,
        int status,
        String contentType,
        String referer,
        int historyId,
        String source,
        long firstTime,
        long lastTime,
        int hits) {

    /** Returns a copy with one more hit at the given time. */
    public Location hit(long time) {
        return new Location(
                url,
                method,
                status,
                contentType,
                referer,
                historyId,
                source,
                firstTime,
                Math.max(lastTime, time),
                hits + 1);
    }
}
