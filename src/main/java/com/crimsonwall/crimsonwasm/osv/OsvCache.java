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

import com.crimsonwall.crimsonwasm.util.Json;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * A disk cache of OSV answers. It stops the add-on from asking the service again for the same
 * component version. It also caches a clean answer, so a safe component is not asked again. Each
 * entry has a time, so an old answer is dropped.
 */
public final class OsvCache {

    private static final Logger LOGGER = LogManager.getLogger(OsvCache.class);

    private final Path file;
    private final long ttlMillis;
    private final Map<String, Entry> entries = new LinkedHashMap<>();
    private boolean dirty;

    /** One cached answer: the time and the vulnerability ids. An empty list means no vulnerability. */
    private record Entry(long timestamp, List<String> ids) {}

    /**
     * Creates the cache and loads the file.
     *
     * @param file the cache file
     * @param ttlDays the number of days an answer stays valid
     */
    public OsvCache(Path file, int ttlDays) {
        this.file = file;
        // Zero days means every entry is expired. The settings keep users at one day or more.
        this.ttlMillis = Math.max(0, ttlDays) * 24L * 60 * 60 * 1000;
        load();
    }

    /**
     * Returns the cached ids for a key, or null when there is no fresh answer. An empty list means
     * the component has no known vulnerability.
     *
     * @param key the component key
     * @return the ids, or null
     */
    public synchronized List<String> get(String key) {
        Entry entry = entries.get(key);
        if (entry == null || System.currentTimeMillis() - entry.timestamp() >= ttlMillis) {
            return null;
        }
        return new ArrayList<>(entry.ids());
    }

    /**
     * Stores an answer. An empty list is kept, so a safe component is not asked again.
     *
     * @param key the component key
     * @param ids the vulnerability ids
     */
    public synchronized void put(String key, List<String> ids) {
        entries.put(key, new Entry(System.currentTimeMillis(), new ArrayList<>(ids)));
        dirty = true;
    }

    /** Writes the cache to disk when it changed. */
    public synchronized void flush() {
        if (!dirty || file == null) {
            return;
        }
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, Entry> e : entries.entrySet()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            sb.append(quote(e.getKey())).append(":{\"ts\":").append(e.getValue().timestamp());
            sb.append(",\"ids\":[");
            for (int i = 0; i < e.getValue().ids().size(); i++) {
                if (i > 0) {
                    sb.append(',');
                }
                sb.append(quote(e.getValue().ids().get(i)));
            }
            sb.append("]}");
        }
        sb.append('}');
        try {
            Path tmp = file.resolveSibling(file.getFileName() + ".tmp");
            if (file.getParent() != null) {
                Files.createDirectories(file.getParent());
            }
            Files.writeString(tmp, sb.toString(), StandardCharsets.UTF_8);
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING);
            dirty = false;
        } catch (IOException e) {
            LOGGER.debug("Cannot write the OSV cache: {}", e.getMessage());
        }
    }

    /** Reads the cache file. A damaged file is ignored. */
    private synchronized void load() {
        if (file == null || !Files.isRegularFile(file)) {
            return;
        }
        try {
            Object root = Json.parse(Files.readString(file, StandardCharsets.UTF_8));
            if (!(root instanceof Map<?, ?> map)) {
                return;
            }
            for (Map.Entry<?, ?> e : map.entrySet()) {
                if (!(e.getValue() instanceof Map<?, ?> value)) {
                    continue;
                }
                long ts = value.get("ts") instanceof Number n ? n.longValue() : 0;
                List<String> ids = new ArrayList<>();
                if (value.get("ids") instanceof List<?> list) {
                    for (Object id : list) {
                        if (id != null) {
                            ids.add(id.toString());
                        }
                    }
                }
                entries.put(e.getKey().toString(), new Entry(ts, ids));
            }
        } catch (RuntimeException | IOException e) {
            LOGGER.debug("Cannot read the OSV cache: {}", e.getMessage());
        }
    }

    /** Returns a JSON string with the needed characters escaped. */
    private static String quote(String text) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"' || c == '\\') {
                sb.append('\\').append(c);
            } else if (c < 0x20) {
                sb.append(' ');
            } else {
                sb.append(c);
            }
        }
        return sb.append('"').toString();
    }
}
