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

import com.crimsonwall.crimsonwasm.parser.Deadline;
import java.util.EnumMap;
import java.util.EnumSet;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;

/** Gives categories to one string, for filters in the UI and API. */
public final class StringCategorizer {

    /** The categories of requirement S5. */
    public enum Category {
        URL,
        HOST,
        IP,
        EMAIL,
        FILE_PATH,
        SQL,
        API_ROUTE,
        VERSION,
        SECRET
    }

    private static final Map<Category, Pattern> PATTERNS = new EnumMap<>(Category.class);

    static {
        PATTERNS.put(Category.URL, Pattern.compile("(?i)(?:https?|wss?|ftp)://[^\\s\"']"));
        PATTERNS.put(
                Category.HOST,
                Pattern.compile(
                        "(?i)(?<![a-z0-9-])(?:[a-z0-9-]{1,63}+\\.){1,6}"
                                + "(?:com|net|org|io|dev|app|internal|corp|local|lan|co\\.[a-z]{2})"
                                + "(?![a-z0-9])"));
        PATTERNS.put(Category.IP, Pattern.compile("(?<![0-9.])(?:\\d{1,3}\\.){3}\\d{1,3}(?!\\d)"));
        PATTERNS.put(
                Category.EMAIL,
                Pattern.compile("[\\w.%+-]{1,64}+@[A-Za-z0-9.-]{1,200}\\.[A-Za-z]{2}"));
        PATTERNS.put(
                Category.FILE_PATH,
                Pattern.compile("[A-Za-z]:\\\\|(?:/[\\w.+-]{1,64}+){2}|[\\w-]/[\\w-]{1,64}+\\.\\w"));
        PATTERNS.put(
                Category.SQL,
                Pattern.compile(
                        "(?i)select\\s[^;]{1,200}?\\sfrom\\s|insert\\s+into\\s|delete\\s+from\\s"
                                + "|update\\s+\\w{1,64}+\\s+set\\s|create\\s+table\\s"));
        PATTERNS.put(Category.API_ROUTE, Pattern.compile("(?i)/(?:api|rest|graphql|v[0-9])(?:/|$)"));
        PATTERNS.put(Category.VERSION, Pattern.compile("\\d{1,6}+\\.\\d{1,6}+\\.\\d"));
    }

    /** This class has static methods only. */
    private StringCategorizer() {}

    /**
     * Gets the categories of a string.
     *
     * @param value the text
     * @param secretRules the rules that define a secret
     * @return the categories, can be empty
     */
    public static Set<Category> categorize(String value, java.util.List<Rule> secretRules) {
        Set<Category> set = EnumSet.noneOf(Category.class);
        if (value == null) {
            return set;
        }
        Deadline deadline = new Deadline(1_000);
        PATTERNS.forEach(
                (category, pattern) -> {
                    try {
                        CharSequence text =
                                new BoundedCharSequence(
                                        value, 200_000L + 100L * value.length(), deadline);
                        if (pattern.matcher(text).find()) {
                            set.add(category);
                        }
                    } catch (BoundedCharSequence.LimitException | StackOverflowError e) {
                        // A hard string gets no category.
                    }
                });
        if (new RuleScanner(secretRules, deadline).hasSecret(value)) {
            set.add(Category.SECRET);
        }
        return set;
    }
}
