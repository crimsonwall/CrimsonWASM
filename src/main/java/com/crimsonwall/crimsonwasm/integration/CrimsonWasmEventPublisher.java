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
package com.crimsonwall.crimsonwasm.integration;

import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.util.LinkedHashMap;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.zaproxy.zap.ZAP;
import org.zaproxy.zap.eventBus.Event;
import org.zaproxy.zap.eventBus.EventPublisher;

/**
 * Publishes CrimsonWasm events on the ZAP event bus. Events never hold secret values. ZAP events are
 * synchronous, so only the worker thread publishes them.
 */
public class CrimsonWasmEventPublisher implements EventPublisher {

    public static final String PUBLISHER_NAME = "crimsonwasm";
    public static final String MODULE_ADDED = "module.added";
    public static final String MODULE_SEEN = "module.seen";
    public static final String MODULE_ANALYZED = "module.analyzed";
    public static final String FINDING_ADDED = "finding.added";
    public static final String INVENTORY_CLEARED = "inventory.cleared";

    private static final Logger LOGGER = LogManager.getLogger(CrimsonWasmEventPublisher.class);

    private volatile boolean registered;

    @Override
    public String getPublisherName() {
        return PUBLISHER_NAME;
    }

    public void register() {
        if (ZAP.getEventBus() != null) {
            ZAP.getEventBus()
                    .registerPublisher(
                            this,
                            MODULE_ADDED,
                            MODULE_SEEN,
                            MODULE_ANALYZED,
                            FINDING_ADDED,
                            INVENTORY_CLEARED);
            registered = true;
        }
    }

    public void unregister() {
        if (registered && ZAP.getEventBus() != null) {
            ZAP.getEventBus().unregisterPublisher(this);
        }
        registered = false;
    }

    /** Returns the event parameters of one module. */
    public static Map<String, String> parameters(ModuleEntry entry, Location location) {
        Map<String, String> p = new LinkedHashMap<>();
        p.put("sha256", entry.id());
        p.put("size", String.valueOf(entry.size()));
        p.put("kind", entry.kind().name());
        p.put("toolchain", entry.toolchain());
        if (location != null) {
            p.put("url", location.url());
            p.put("historyId", String.valueOf(location.historyId()));
        }
        return p;
    }

    /** Publishes a module event. */
    public void module(String type, ModuleEntry entry, Location location) {
        publish(type, parameters(entry, location));
    }

    /** Publishes a finding event. The event holds the type only. */
    public void finding(ModuleEntry entry, Location location, Finding finding) {
        Map<String, String> p = parameters(entry, location);
        p.put("findingType", finding.category().name());
        publish(FINDING_ADDED, p);
    }

    public void cleared() {
        publish(INVENTORY_CLEARED, new LinkedHashMap<>());
    }

    private void publish(String type, Map<String, String> params) {
        if (!registered) {
            return;
        }
        try {
            ZAP.getEventBus().publishSyncEvent(this, new Event(this, type, null, params));
        } catch (RuntimeException e) {
            LOGGER.debug("Cannot publish event {}", type, e);
        }
    }
}
