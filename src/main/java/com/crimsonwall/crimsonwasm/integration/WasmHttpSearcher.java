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

import com.crimsonwall.crimsonwasm.WasmCore;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.WasmString;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.Masker;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import com.crimsonwall.crimsonwasm.store.ModuleState;
import com.crimsonwall.crimsonwasm.store.RegexDeadline;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.search.SearchMatch;
import org.zaproxy.zap.extension.search.ExtensionSearch;
import org.zaproxy.zap.extension.search.HttpSearcher;
import org.zaproxy.zap.extension.search.SearchResult;

/** Puts matches in decoded module strings into the ZAP Search tab. */
public class WasmHttpSearcher implements HttpSearcher {

    private static final Logger LOGGER = LogManager.getLogger(WasmHttpSearcher.class);

    private static final int MAX_PER_MODULE = 100;
    private static final int DEFAULT_MAX = 10_000;
    /** The time budget of one search. A search can analyse many modules. */
    private static final long SEARCH_MILLIS = 60_000;

    private final WasmCore core;

    public WasmHttpSearcher(WasmCore core) {
        this.core = core;
    }

    @Override
    public String getName() {
        return "Crimson Wasm";
    }

    @Override
    public List<SearchResult> search(Pattern pattern, boolean inverse) {
        return search(pattern, inverse, DEFAULT_MAX);
    }

    @Override
    public List<SearchResult> search(Pattern pattern, boolean inverse, int maximumMatches) {
        List<SearchResult> results = new ArrayList<>();
        int max = maximumMatches > 0 ? maximumMatches : DEFAULT_MAX;
        long end = System.currentTimeMillis() + SEARCH_MILLIS;
        for (ModuleEntry entry : core.inventory().modules()) {
            if (System.currentTimeMillis() > end) {
                LOGGER.warn("Crimson Wasm search stopped at the time limit. Results are not complete.");
                break;
            }
            if (entry.state() != ModuleState.ANALYSED || results.size() >= max) {
                continue;
            }
            HttpMessage msg = message(entry);
            if (msg == null) {
                continue;
            }
            AnalysisResult analysis = core.analysis(entry.id());
            Masker masker = core.masker(entry.id(), core.bytes(entry.id()));
            List<String> found = matches(pattern, analysis, masker, end);
            // Null means that the time ended before the module was fully searched.
            if (found == null) {
                continue;
            }
            if (inverse) {
                if (found.isEmpty()) {
                    results.add(result(msg, pattern, ""));
                }
                continue;
            }
            for (String value : found) {
                if (results.size() >= max) {
                    break;
                }
                results.add(result(msg, pattern, value));
            }
        }
        return results;
    }

    /**
     * Returns the matches in the strings of one module, masked. Returns null when a time limit
     * ended the search before the first match, because "no match" is then not known.
     */
    static List<String> matches(
            Pattern pattern, AnalysisResult result, Masker masker, long end) {
        List<String> found = new ArrayList<>();
        if (result == null) {
            return found;
        }
        for (WasmString string : result.strings()) {
            if (found.size() >= MAX_PER_MODULE) {
                break;
            }
            if (System.currentTimeMillis() > end) {
                return found.isEmpty() ? null : found;
            }
            try {
                Matcher matcher = pattern.matcher(RegexDeadline.wrap(string.value(), 200));
                if (matcher.find()) {
                    // Mask the full string first. A part of a secret must not show.
                    String masked = masker.mask(string);
                    found.add(masked.equals(string.value()) ? matcher.group() : masked);
                }
            } catch (RegexDeadline.TimeoutException | StackOverflowError e) {
                return found.isEmpty() ? null : found;
            }
        }
        return found;
    }

    private static HttpMessage message(ModuleEntry entry) {
        for (Location location : entry.locations()) {
            HistoryReference ref = HistoryMessages.reference(location.historyId());
            if (ref != null) {
                try {
                    return ref.getHttpMessage();
                } catch (Exception e) {
                    return null;
                }
            }
        }
        return null;
    }

    private SearchResult result(HttpMessage msg, Pattern pattern, String found) {
        return new SearchResult(
                ExtensionSearch.Type.Custom,
                getName(),
                pattern.pattern(),
                found,
                new SearchMatch(msg, SearchMatch.Location.RESPONSE_BODY, 0, 0));
    }
}
