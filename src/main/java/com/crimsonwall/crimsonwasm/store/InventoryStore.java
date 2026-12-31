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

import java.util.List;

/** Saves the inventory. The session database implements this interface. */
public interface InventoryStore {

    /** Returns all saved entries. */
    List<ModuleEntry> load();

    /** Saves one entry with its locations and findings. */
    void save(ModuleEntry entry);

    /** Deletes one entry. */
    void delete(String id);

    /** Deletes all entries. */
    void deleteAll();

    /**
     * Saves one sighting of a known module. The default saves the full entry.
     *
     * @param entry the module
     * @param location the new or changed location
     * @param added true when the location is new
     */
    default void saveSighting(ModuleEntry entry, Location location, boolean added) {
        save(entry);
    }

    /**
     * Saves a new location that takes the place of an old one. The default saves the full entry.
     *
     * @param entry the module
     * @param removed the location to delete
     * @param added the new location
     */
    default void replaceLocation(ModuleEntry entry, Location removed, Location added) {
        save(entry);
    }
}
