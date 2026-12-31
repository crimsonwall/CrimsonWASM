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

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Consumer;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The modules that ZAP saw. The inventory is in memory, and it saves each change to the store. The
 * UI, the API and the alerts read the inventory. All methods are thread safe.
 */
public final class Inventory {

    private static final Logger LOGGER = LogManager.getLogger(Inventory.class);

    /** The result of {@link #addLocation}. */
    public enum Added {
        /** The inventory has this location already. */
        DUPLICATE,
        /** The module is new. */
        NEW_MODULE,
        /** The module is known and the location is new. */
        NEW_LOCATION,
        /** The location is known and the hit count went up. */
        SEEN_AGAIN,
        /** The location limit is full. The new sighting adds a hit to a stored location. */
        CAPPED
    }

    /** The largest number of stored locations of one URL in one module. */
    static final int MAX_LOCATIONS_PER_URL = 50;

    /** The largest number of stored locations of one module. */
    static final int MAX_LOCATIONS = 2_000;

    private final Map<String, ModuleEntry> modules = new LinkedHashMap<>();
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();
    private volatile InventoryStore store;

    public void setStore(InventoryStore value) {
        store = value;
    }

    public void addListener(Runnable listener) {
        listeners.add(listener);
    }

    public void removeListener(Runnable listener) {
        listeners.remove(listener);
    }

    private void changed() {
        for (Runnable listener : listeners) {
            listener.run();
        }
    }

    /** Replaces the memory content with the saved content of the store. */
    public void load() {
        InventoryStore s = store;
        synchronized (this) {
            modules.clear();
            if (s != null) {
                for (ModuleEntry entry : s.load()) {
                    modules.put(entry.id(), entry);
                }
            }
        }
        changed();
    }

    /** Removes all entries from memory only. Use this before a session change. */
    public void unload() {
        synchronized (this) {
            modules.clear();
        }
        changed();
    }

    /** Removes all entries from memory and from the store. */
    public void clear() {
        synchronized (this) {
            modules.clear();
            if (store != null) {
                store.deleteAll();
            }
        }
        changed();
    }

    public synchronized ModuleEntry get(String id) {
        ModuleEntry entry = modules.get(id);
        return entry == null ? null : entry.copy();
    }

    /** Returns copies of all entries in the order of first sight. */
    public synchronized List<ModuleEntry> modules() {
        List<ModuleEntry> result = new ArrayList<>(modules.size());
        for (ModuleEntry entry : modules.values()) {
            result.add(entry.copy());
        }
        return result;
    }

    public synchronized int size() {
        return modules.size();
    }

    public synchronized int locationCount() {
        return modules.values().stream().mapToInt(m -> m.locations().size()).sum();
    }

    /** Returns true when the module has a location with this URL and history id. */
    public synchronized boolean hasHistoryLocation(String id, String url, int historyId) {
        ModuleEntry entry = modules.get(id);
        return entry != null
                && historyId > 0
                && entry.locations().stream()
                        .anyMatch(l -> l.historyId() == historyId && l.url().equals(url));
    }

    /**
     * Returns the id of the newest real module that ZAP saw at the URL.
     *
     * @return the id, or null
     */
    public synchronized String moduleIdForUrl(String url) {
        String result = null;
        long newest = -1;
        for (ModuleEntry entry : modules.values()) {
            if (entry.isPlaceholder()) {
                continue;
            }
            for (Location location : entry.locations()) {
                if (location.url().equals(url) && location.lastTime() > newest) {
                    newest = location.lastTime();
                    result = entry.id();
                }
            }
        }
        return result;
    }

    /** Returns the ids of other modules that ZAP saw at one of the URLs of this module. */
    public synchronized List<String> otherModulesAtSameUrls(String id) {
        ModuleEntry entry = modules.get(id);
        List<String> result = new ArrayList<>();
        if (entry == null) {
            return result;
        }
        for (ModuleEntry other : modules.values()) {
            if (other.id().equals(id) || other.isPlaceholder()) {
                continue;
            }
            boolean shared =
                    other.locations().stream()
                            .anyMatch(
                                    o ->
                                            entry.locations().stream()
                                                    .anyMatch(m -> m.url().equals(o.url())));
            if (shared) {
                result.add(other.id());
            }
        }
        return result;
    }

    /**
     * Adds a location. Creates the module when it is new.
     *
     * @param template the new module, used only when the id is not known
     * @param location the location
     * @return what changed
     */
    public Added addLocation(ModuleEntry template, Location location) {
        Added result;
        synchronized (this) {
            ModuleEntry entry = modules.get(template.id());
            if (entry == null) {
                entry = template.copy();
                entry.setFirstSeen(location.firstTime());
                entry.setLastSeen(location.lastTime());
                modules.put(entry.id(), entry);
                entry.locations().add(location);
                result = Added.NEW_MODULE;
            } else {
                int index = indexOf(entry, location);
                if (index >= 0 && location.historyId() > 0) {
                    return Added.DUPLICATE;
                }
                if (index >= 0) {
                    result = Added.SEEN_AGAIN;
                } else {
                    index = fullIndex(entry, location);
                    result = index < 0 ? Added.NEW_LOCATION : Added.CAPPED;
                }
                Location changedLocation = location;
                if (index < 0) {
                    entry.locations().add(location);
                } else {
                    changedLocation = entry.locations().get(index).hit(location.lastTime());
                    entry.locations().set(index, changedLocation);
                }
                entry.setLastSeen(Math.max(entry.lastSeen(), location.lastTime()));
                persistSighting(entry, changedLocation, result == Added.NEW_LOCATION);
            }
            if (result == Added.NEW_MODULE) {
                persist(entry);
            }
        }
        changed();
        return result;
    }

    /**
     * Returns the stored location that takes the hit when a limit is full, or -1 when there is room.
     */
    private static int fullIndex(ModuleEntry entry, Location location) {
        int count = 0;
        int last = -1;
        for (int i = 0; i < entry.locations().size(); i++) {
            if (entry.locations().get(i).url().equals(location.url())) {
                count++;
                last = i;
            }
        }
        if (count >= MAX_LOCATIONS_PER_URL) {
            return last;
        }
        return entry.locations().size() >= MAX_LOCATIONS ? entry.locations().size() - 1 : -1;
    }

    /** Saves one sighting. A store error must not stop the capture. */
    private void persistSighting(ModuleEntry entry, Location location, boolean added) {
        InventoryStore s = store;
        if (s == null) {
            return;
        }
        try {
            s.saveSighting(entry, location, added);
        } catch (RuntimeException e) {
            LOGGER.warn("Cannot save a location of module {}", entry.id(), e);
        }
    }

    private static int indexOf(ModuleEntry entry, Location location) {
        for (int i = 0; i < entry.locations().size(); i++) {
            Location other = entry.locations().get(i);
            if (other.url().equals(location.url())
                    && other.historyId() == location.historyId()
                    && (location.historyId() > 0
                            || (other.source().equals(location.source())
                                    && other.status() == location.status()))) {
                return i;
            }
        }
        return -1;
    }

    /**
     * Changes one entry and saves it.
     *
     * @return the changed copy, or null when the id is not known
     */
    public ModuleEntry update(String id, Consumer<ModuleEntry> change) {
        ModuleEntry result;
        synchronized (this) {
            ModuleEntry entry = modules.get(id);
            if (entry == null) {
                return null;
            }
            change.accept(entry);
            persist(entry);
            result = entry.copy();
        }
        changed();
        return result;
    }

    public void remove(String id) {
        synchronized (this) {
            if (modules.remove(id) == null) {
                return;
            }
            if (store != null) {
                store.delete(id);
            }
        }
        changed();
    }

    private void persist(ModuleEntry entry) {
        InventoryStore s = store;
        if (s == null) {
            return;
        }
        try {
            s.save(entry);
        } catch (RuntimeException e) {
            LOGGER.warn("Cannot save module {}", entry.id(), e);
        }
    }
}
