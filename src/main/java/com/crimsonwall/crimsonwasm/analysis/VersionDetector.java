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
package com.crimsonwall.crimsonwasm.analysis;

import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.parser.Deadline;
import com.crimsonwall.crimsonwasm.util.Json;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Finds component versions. The library signatures come from signatures.json. */
public final class VersionDetector {

    /** The version sources. The OSV lookup reads them. */
    public static final String CARGO_PUBLIC = "cargo path";

    public static final String CARGO_OTHER = "cargo path (not public)";
    public static final String NPM_PATH = "package path";
    public static final String NPM_CDN = "public cdn path";
    public static final String GO_DEPENDENCY = "go build info";
    public static final String GO_MAIN = "go main module";
    public static final String GO_REPLACED = "go replaced module";

    private static final int MAX_VERSIONS = 1_000;
    private static final int MAX_GENERIC = 50;
    private static final int MAX_PER_STRING = 200;

    /** One library signature. */
    private record Signature(
            String component,
            Pattern pattern,
            List<String> keywords,
            String confidence,
            String marker) {}

    private static final List<Signature> SIGNATURES = load();

    private static final Pattern CARGO =
            Pattern.compile(
                    "(?:registry[/\\\\]src[/\\\\]([^/\\\\]{1,100}+)|[/\\\\]rust[/\\\\]deps)[/\\\\]"
                            + "([A-Za-z0-9_-]{1,64}?)-(\\d{1,6}+\\.\\d{1,6}+\\.\\d{1,6}+"
                            + "(?:[-+][0-9A-Za-z.+-]{1,40}?)?)[/\\\\]");

    private static final Pattern NPM =
            Pattern.compile(
                    "(node_modules/|/npm/|unpkg\\.com/|esm\\.sh/)(?:\\.pnpm/)?"
                            + "((?:@[a-z0-9._-]{1,60}+[/+])?[a-z0-9._-]{1,60}+)@"
                            + "(\\d{1,6}+\\.\\d{1,6}+\\.\\d{1,6}+)");

    private static final Pattern GENERIC =
            Pattern.compile(
                    "([A-Za-z][A-Za-z_+]{2,30}+)[ /_-]v?"
                            + "(\\d{1,4}+\\.\\d{1,4}+\\.\\d{1,5}+)(?![.\\d])");

    private static final Set<String> STOP_WORDS =
            Set.of("version", "the", "and", "http", "https", "section", "rfc", "iso", "ver");

    private final Map<String, VersionInfo> found = new LinkedHashMap<>();
    private final Map<Signature, List<VersionInfo>> waiting = new LinkedHashMap<>();
    private final java.util.Set<String> markers = new java.util.HashSet<>();
    private final Deadline deadline;
    private int generic;
    private boolean cargo;

    /**
     * Makes a detector.
     *
     * @param deadline the time budget
     */
    public VersionDetector(Deadline deadline) {
        this.deadline = deadline;
    }

    /** Reads signatures.json. */
    private static List<Signature> load() {
        List<Signature> list = new ArrayList<>();
        for (Object item : (List<?>) Json.resource("signatures.json")) {
            Map<?, ?> m = (Map<?, ?>) item;
            list.add(
                    new Signature(
                            (String) m.get("component"),
                            Pattern.compile((String) m.get("pattern")),
                            ((List<?>) m.get("keywords"))
                                    .stream()
                                            .map(k -> ((String) k).toLowerCase(Locale.ROOT))
                                            .toList(),
                            (String) m.get("confidence"),
                            (String) m.get("marker")));
        }
        return list;
    }

    /**
     * Returns true when a string had a Cargo registry path.
     *
     * @return true for a Rust sign
     */
    public boolean sawCargoPath() {
        return cargo;
    }

    /** Orders the confidence values. */
    private static int rank(String confidence) {
        return "high".equals(confidence) ? 2 : "medium".equals(confidence) ? 1 : 0;
    }

    /**
     * Adds one version. The entry with the higher confidence stays.
     *
     * @param component the component name
     * @param version the version text
     * @param source where it came from
     * @param confidence high, medium or low
     * @param offset the file offset, or -1
     */
    public void add(
            String component, String version, String source, String confidence, long offset) {
        if (component.isBlank() || version.isBlank()) {
            return;
        }
        String key = component.toLowerCase(Locale.ROOT) + '\0' + version;
        VersionInfo old = found.get(key);
        if (old == null && found.size() >= MAX_VERSIONS) {
            return;
        }
        if (old == null || rank(confidence) > rank(old.confidence())) {
            found.put(key, new VersionInfo(component, version, source, confidence, offset));
        }
    }

    /**
     * Scans one string.
     *
     * @param value the text
     * @param offset the file offset
     */
    public void scan(String value, long offset) {
        String lower = value.toLowerCase(Locale.ROOT);
        if (lower.contains("sqlite3")) {
            markers.add("sqlite3");
        }
        try {
            boolean digits = lower.indexOf('.') >= 0;
            if (!digits) {
                return;
            }
            for (Signature s : SIGNATURES) {
                if (s.keywords().stream().noneMatch(lower::contains)) {
                    continue;
                }
                Matcher m = matcher(s.pattern(), value);
                for (int n = 0; n < MAX_PER_STRING && m.find(); n++) {
                    if (s.marker() == null) {
                        add(
                                s.component(),
                                m.group(1),
                                "signature",
                                s.confidence(),
                                offset + m.start());
                    } else {
                        List<VersionInfo> list =
                                waiting.computeIfAbsent(s, k -> new ArrayList<>());
                        if (list.size() < 10) {
                            list.add(
                                    new VersionInfo(
                                            s.component(),
                                            m.group(1),
                                            "signature",
                                            s.confidence(),
                                            offset + m.start()));
                        }
                    }
                }
            }
            if (lower.contains("registry") || lower.contains("deps")) {
                Matcher m = matcher(CARGO, value);
                for (int n = 0; n < MAX_PER_STRING && m.find(); n++) {
                    cargo = true;
                    add(m.group(2), m.group(3), cargoSource(value, m), "high", offset + m.start());
                }
            }
            if (lower.indexOf('@') >= 0) {
                Matcher m = matcher(NPM, value);
                for (int n = 0; n < MAX_PER_STRING && m.find(); n++) {
                    add(
                            m.group(2).replace('+', '/'),
                            m.group(3),
                            npmSource(value, m),
                            "medium",
                            offset + m.start());
                }
            }
            Matcher m = matcher(GENERIC, value);
            for (int n = 0; n < MAX_PER_STRING && generic < MAX_GENERIC && m.find(); n++) {
                if (!STOP_WORDS.contains(m.group(1).toLowerCase(Locale.ROOT))) {
                    int before = found.size();
                    add(m.group(1), m.group(2), "generic text", "low", offset + m.start());
                    generic += found.size() - before;
                }
            }
        } catch (BoundedCharSequence.LimitException | StackOverflowError e) {
            // The string is too hard for the pattern. The other strings still count.
        }
    }

    /**
     * Tells if a Cargo path shows a public crate. A private registry and a local folder are not
     * public. Only a public crate name can leave ZAP.
     */
    private static String cargoSource(String value, Matcher m) {
        String index = m.group(1);
        boolean open =
                index == null
                        // The standard library build uses this absolute path.
                        ? m.start() == 0 || !isPathChar(value.charAt(m.start() - 1))
                        : index.startsWith("index.crates.io-")
                                || index.startsWith("github.com-1ecc6299db9ec823");
        return open ? CARGO_PUBLIC : CARGO_OTHER;
    }

    /** Tells if a package path shows a public CDN, which proves that the package is public. */
    private static String npmSource(String value, Matcher m) {
        boolean cdn =
                ("unpkg.com/".equals(m.group(1)) || "esm.sh/".equals(m.group(1)))
                        && (m.start() == 0 || value.charAt(m.start() - 1) == '/');
        return cdn ? NPM_CDN : NPM_PATH;
    }

    /** Tells if a character can be a part of a path. */
    private static boolean isPathChar(char c) {
        return Character.isLetterOrDigit(c) || "_./\\-".indexOf(c) >= 0;
    }

    /** Makes a matcher with a read limit. */
    private Matcher matcher(Pattern pattern, String value) {
        long reads = 200_000L + 200L * value.length();
        return pattern.matcher(new BoundedCharSequence(value, reads, deadline));
    }

    /**
     * Gets the versions. Signatures with a marker count only when the module has the marker.
     *
     * @return the list
     */
    public List<VersionInfo> results() {
        waiting.forEach(
                (signature, list) -> {
                    if (markers.contains(signature.marker())) {
                        list.forEach(
                                v ->
                                        add(
                                                v.component(),
                                                v.version(),
                                                v.source(),
                                                v.confidence(),
                                                v.offset()));
                    }
                });
        return new ArrayList<>(found.values());
    }
}
