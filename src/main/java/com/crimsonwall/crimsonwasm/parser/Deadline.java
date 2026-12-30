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
package com.crimsonwall.crimsonwasm.parser;

/** The time budget for one module. All long loops must ask it. */
public final class Deadline {

    /** The end time in nanoseconds. */
    private final long end;

    /** True after the first expired check. */
    private boolean hit;

    /**
     * Starts a budget.
     *
     * @param millis the budget in milliseconds
     */
    public Deadline(long millis) {
        long safe = Math.max(0, Math.min(millis, 86_400_000L));
        this.end = System.nanoTime() + safe * 1_000_000L;
    }

    /**
     * Returns true when no time remains.
     *
     * @return true after the end time
     */
    public boolean expired() {
        if (!hit && System.nanoTime() - end >= 0) {
            hit = true;
        }
        return hit;
    }

    /**
     * Returns true when a check found no remaining time.
     *
     * @return true if work stopped early
     */
    public boolean wasHit() {
        return hit;
    }
}
