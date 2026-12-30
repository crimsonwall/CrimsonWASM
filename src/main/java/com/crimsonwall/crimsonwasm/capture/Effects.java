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
package com.crimsonwall.crimsonwasm.capture;

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.store.Inventory;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;

/** The actions that follow a capture: events, tags, alerts and derived records. */
public interface Effects {

    /** A module has a new or repeated location. The worker calls this after {@link #analysed}. */
    void located(ModuleEntry entry, Location location, CaptureJob job, Inventory.Added added);

    /** The engine analysed a module for the first time. */
    void analysed(ModuleEntry entry, AnalysisResult result, byte[] data, CaptureJob job);
}
