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

import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;

/**
 * The running exports. Each export has its own cancel flag, so a new export does not remove the
 * cancel of an earlier one. The methods are thread safe.
 */
final class ExportJobs {

    private final Set<AtomicBoolean> active = new HashSet<>();

    /** Starts one export and returns its cancel flag. */
    synchronized AtomicBoolean start() {
        AtomicBoolean cancelled = new AtomicBoolean();
        active.add(cancelled);
        return cancelled;
    }

    /** Ends one export. */
    synchronized void end(AtomicBoolean cancelled) {
        active.remove(cancelled);
    }

    /** Cancels all exports that run or wait. */
    synchronized void cancelAll() {
        active.forEach(flag -> flag.set(true));
    }

    /** Tells if an export runs or waits. */
    synchronized boolean running() {
        return !active.isEmpty();
    }
}
