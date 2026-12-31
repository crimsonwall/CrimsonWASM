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

import com.crimsonwall.crimsonwasm.analysis.VersionDetector;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.util.Json;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/** Maps detected versions to OSV components. It only keeps public packages with exact versions. */
public final class OsvEcosystem {

    /** The largest number of components checked for one module. */
    public static final int MAX_COMPONENTS = 200;

    private static final Pattern VERSION =
            Pattern.compile("v?\\d+(?:\\.\\d+){1,3}(?:[-+][A-Za-z0-9.]+)?");

    /** The names and prefixes of packages that are public. */
    private static final Map<?, ?> PUBLIC = (Map<?, ?>) Json.resource("public-packages.json");

    private OsvEcosystem() {}

    /**
     * Returns the components to check for one module, without a deny list.
     *
     * @param result the analysis result
     * @return the components, never null
     */
    public static List<Component> components(AnalysisResult result) {
        return components(result, List.of());
    }

    /**
     * Returns the components to check for one module. It only returns packages that are known to be
     * public. It removes duplicates and keeps at most {@link #MAX_COMPONENTS} components.
     *
     * <p>.NET assemblies are not checked. An assembly version is not a NuGet package version.
     *
     * @param result the analysis result
     * @param deny lower-case name prefixes that must not be sent
     * @return the components, never null
     */
    public static List<Component> components(AnalysisResult result, List<String> deny) {
        Map<String, Component> out = new LinkedHashMap<>();
        if (result != null) {
            for (VersionInfo v : result.versions()) {
                String eco = ecosystem(v);
                if (eco == null || !isVersion(v.version()) || denied(v.component(), deny)) {
                    continue;
                }
                Component c = new Component(v.component(), eco, clean(v.version()), v.offset());
                out.putIfAbsent(c.key(), c);
            }
        }
        List<Component> list = new ArrayList<>(out.values());
        return list.size() > MAX_COMPONENTS ? list.subList(0, MAX_COMPONENTS) : list;
    }

    /** Returns true when the user put a prefix of the name on the deny list. */
    private static boolean denied(String name, List<String> deny) {
        String lower = name.toLowerCase(Locale.ROOT);
        return deny.stream().anyMatch(lower::startsWith);
    }

    /** Returns the OSV ecosystem of a public package, or null for all other versions. */
    private static String ecosystem(VersionInfo v) {
        String name = v.component();
        String source = v.source() == null ? "" : v.source();
        switch (source) {
            case VersionDetector.CARGO_PUBLIC:
                return "crates.io";
            case VersionDetector.NPM_CDN:
                return "npm";
            case VersionDetector.NPM_PATH:
                return list("npm").contains(name) || startsWithAny(name, "npmScopes")
                        ? "npm"
                        : null;
            case VersionDetector.GO_DEPENDENCY:
                return startsWithAny(name, "go") ? "Go" : null;
            default:
                return null;
        }
    }

    /** Returns one list of the public package file. */
    private static List<?> list(String key) {
        return (List<?>) PUBLIC.get(key);
    }

    /** Returns true when the name starts with a prefix of the list. */
    private static boolean startsWithAny(String name, String key) {
        return list(key).stream().anyMatch(prefix -> name.startsWith((String) prefix));
    }

    /** Returns true when the text looks like a version number. */
    static boolean isVersion(String text) {
        return text != null && VERSION.matcher(text.trim()).matches();
    }

    /** Removes a leading v and the build metadata that OSV does not use. */
    private static String clean(String version) {
        String v = version.trim();
        if (v.startsWith("v") && v.length() > 1 && Character.isDigit(v.charAt(1))) {
            v = v.substring(1);
        }
        return v;
    }
}
