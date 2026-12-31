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

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.Severity;
import com.crimsonwall.crimsonwasm.util.Json;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * Checks component versions against the OSV database. It reads the cache first. It asks the service
 * only for components that are not cached. It never throws; a failure gives no findings.
 */
public final class OsvClient {

    private static final Logger LOGGER = LogManager.getLogger(OsvClient.class);
    private static final String BATCH_URL = "https://api.osv.dev/v1/querybatch";

    /** The largest number of components in one request to the service. */
    private static final int MAX_BATCH = 100;

    /** The wait after a failed request. No request goes out in this time. */
    private static final long COOLDOWN_MILLIS = 5L * 60 * 1000;

    private final OsvTransport transport;
    private final OsvCache cache;
    private volatile long pausedUntil;

    /**
     * Creates the client.
     *
     * @param transport the HTTP transport
     * @param cache the answer cache
     */
    public OsvClient(OsvTransport transport, OsvCache cache) {
        this.transport = transport;
        this.cache = cache;
    }

    /**
     * Returns one finding for each component that has a known vulnerability.
     *
     * @param result the analysis result
     * @return the findings, never null
     */
    public List<Finding> lookup(AnalysisResult result) {
        return lookup(result, List.of());
    }

    /**
     * Returns one finding for each component that has a known vulnerability. Names that start with a
     * denied prefix do not leave ZAP.
     *
     * @param result the analysis result
     * @param deny lower-case name prefixes
     * @return the findings, never null
     */
    public List<Finding> lookup(AnalysisResult result, List<String> deny) {
        List<Component> components = OsvEcosystem.components(result, deny);
        if (components.isEmpty()) {
            return List.of();
        }
        Map<String, List<String>> answers = new java.util.HashMap<>();
        List<Component> toAsk = new ArrayList<>();
        for (Component c : components) {
            List<String> cached = cache.get(c.key());
            if (cached != null) {
                answers.put(c.key(), cached);
            } else {
                toAsk.add(c);
            }
        }
        // Stop after a failure. An outage or a rate limit must not cause more requests.
        for (int start = 0;
                start < toAsk.size() && System.currentTimeMillis() >= pausedUntil;
                start += MAX_BATCH) {
            List<Component> batch = toAsk.subList(start, Math.min(start + MAX_BATCH, toAsk.size()));
            askBatch(batch, answers);
        }
        cache.flush();
        List<Finding> findings = new ArrayList<>();
        for (Component c : components) {
            List<String> ids = answers.get(c.key());
            if (ids != null && !ids.isEmpty()) {
                findings.add(finding(c, ids));
            }
        }
        return findings;
    }

    /** Asks the service for one batch and stores every answer, including an empty one. */
    private void askBatch(List<Component> batch, Map<String, List<String>> answers) {
        String body = request(batch);
        String text;
        try {
            text = transport.postJson(BATCH_URL, body);
        } catch (Exception e) {
            pausedUntil = System.currentTimeMillis() + COOLDOWN_MILLIS;
            LOGGER.warn("OSV request failed. No new request for 5 minutes: {}", e.getMessage());
            return;
        }
        List<List<String>> results = parse(text);
        // A proxy or portal page is not an answer. Do not cache "no vulnerability" for it.
        if (results == null || results.size() != batch.size()) {
            pausedUntil = System.currentTimeMillis() + COOLDOWN_MILLIS;
            LOGGER.warn("OSV sent no usable answer. No new request for 5 minutes.");
            return;
        }
        for (int i = 0; i < batch.size(); i++) {
            List<String> ids = results.get(i);
            answers.put(batch.get(i).key(), ids);
            cache.put(batch.get(i).key(), ids);
        }
    }

    /** Builds the batch request JSON. */
    private static String request(List<Component> batch) {
        StringBuilder sb = new StringBuilder("{\"queries\":[");
        for (int i = 0; i < batch.size(); i++) {
            Component c = batch.get(i);
            if (i > 0) {
                sb.append(',');
            }
            sb.append("{\"version\":").append(quote(c.version()));
            sb.append(",\"package\":{\"name\":").append(quote(c.name()));
            sb.append(",\"ecosystem\":").append(quote(c.ecosystem())).append("}}");
        }
        return sb.append("]}").toString();
    }

    /** Reads the vulnerability ids of each query. Returns null when the response is not valid. */
    private static List<List<String>> parse(String text) {
        try {
            Object root = Json.parse(text);
            if (root instanceof Map<?, ?> map && map.get("results") instanceof List<?> results) {
                List<List<String>> out = new ArrayList<>();
                for (Object item : results) {
                    if (!(item instanceof Map<?, ?> r)) {
                        return null;
                    }
                    List<String> ids = new ArrayList<>();
                    if (r.get("vulns") instanceof List<?> vulns) {
                        for (Object v : vulns) {
                            if (v instanceof Map<?, ?> vuln && vuln.get("id") != null) {
                                ids.add(vuln.get("id").toString());
                            }
                        }
                    }
                    out.add(ids);
                }
                return out;
            }
        } catch (RuntimeException e) {
            LOGGER.debug("Cannot read the OSV response: {}", e.getMessage());
        }
        return null;
    }

    /** Builds a finding for one vulnerable component. */
    private static Finding finding(Component c, List<String> ids) {
        String first = ids.get(0);
        String detail =
                "OSV ids: "
                        + String.join(", ", ids.subList(0, Math.min(ids.size(), 10)))
                        + ". See https://osv.dev/vulnerability/"
                        + first;
        return new Finding(
                "osv",
                FindingCategory.VULNERABILITY,
                Severity.HIGH,
                "Known vulnerable component",
                c.name() + " " + c.version() + " (" + c.ecosystem() + ")",
                c.offset(),
                0,
                detail);
    }

    /** Returns a JSON string with the needed characters escaped. */
    private static String quote(String text) {
        StringBuilder sb = new StringBuilder("\"");
        for (int i = 0; i < text.length(); i++) {
            char ch = text.charAt(i);
            if (ch == '"' || ch == '\\') {
                sb.append('\\').append(ch);
            } else if (ch < 0x20) {
                sb.append(' ');
            } else {
                sb.append(ch);
            }
        }
        return sb.append('"').toString();
    }
}
