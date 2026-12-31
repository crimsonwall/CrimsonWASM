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

import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.Severity;
import com.crimsonwall.crimsonwasm.util.Json;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * One text rule. The keywords are a fast filter: the rule runs only when a string holds one of them.
 *
 * @param id the stable rule id
 * @param title the display name
 * @param category the finding category
 * @param severity the severity
 * @param pattern the regular expression
 * @param keywords lower-case filter words, empty for no filter
 * @param group the capture group that holds the secret, 0 for the full match
 * @param mask true when the evidence must be masked
 * @param entropy the smallest entropy in bits for each character, 0 for no test
 * @param enabled false to skip the rule
 */
public record Rule(
        String id,
        String title,
        FindingCategory category,
        Severity severity,
        Pattern pattern,
        List<String> keywords,
        int group,
        boolean mask,
        double entropy,
        boolean enabled) {

    /** Returns a copy of this rule that is enabled. */
    public Rule on() {
        return new Rule(
                id, title, category, severity, pattern, keywords, group, mask, entropy, true);
    }

    /**
     * Reads rules from JSON text. Use this to import user rules.
     *
     * @param json a JSON array of rule objects
     * @return the rules
     * @throws IllegalArgumentException for bad JSON or a bad pattern
     */
    public static List<Rule> fromJson(String json) {
        return fromValue(Json.parse(json), FindingCategory.SECRET);
    }

    /**
     * Gets the built-in secret rules.
     *
     * @return the rules
     */
    public static List<Rule> defaultSecretRules() {
        return Defaults.SECRETS;
    }

    /** Gets the built-in debug rules. */
    static List<Rule> defaultDebugRules() {
        return Defaults.DEBUG;
    }

    /** Loads each rule file one time. */
    private static final class Defaults {
        static final List<Rule> SECRETS =
                fromValue(Json.resource("secret-rules.json"), FindingCategory.SECRET);
        static final List<Rule> DEBUG =
                fromValue(Json.resource("debug-rules.json"), FindingCategory.DEBUG);
    }

    /** Converts parsed JSON to rules. */
    private static List<Rule> fromValue(Object value, FindingCategory fallback) {
        if (!(value instanceof List<?> list)) {
            throw new IllegalArgumentException("Rules must be a JSON array");
        }
        List<Rule> rules = new ArrayList<>();
        for (Object item : list) {
            if (!(item instanceof Map<?, ?> m)
                    || !(m.get("id") instanceof String id)
                    || !(m.get("pattern") instanceof String pattern)) {
                throw new IllegalArgumentException("A rule needs an id and a pattern");
            }
            List<String> keywords = new ArrayList<>();
            if (m.get("keywords") instanceof List<?> words) {
                for (Object w : words) {
                    keywords.add(String.valueOf(w).toLowerCase(Locale.ROOT));
                }
            }
            Pattern compiled = Pattern.compile(pattern);
            int group = m.get("group") instanceof Double d ? d.intValue() : 0;
            if (group < 0 || group > compiled.matcher("").groupCount()) {
                throw new IllegalArgumentException("Rule " + id + " has no group " + group);
            }
            rules.add(
                    new Rule(
                            id,
                            m.get("name") instanceof String n ? n : id,
                            m.get("category") instanceof String c
                                    ? FindingCategory.valueOf(c)
                                    : fallback,
                            m.get("severity") instanceof String s
                                    ? Severity.valueOf(s)
                                    : Severity.MEDIUM,
                            compiled,
                            List.copyOf(keywords),
                            group,
                            !Boolean.FALSE.equals(m.get("mask")),
                            m.get("entropy") instanceof Double e ? e : 0,
                            !Boolean.FALSE.equals(m.get("enabled"))));
        }
        return List.copyOf(rules);
    }
}
