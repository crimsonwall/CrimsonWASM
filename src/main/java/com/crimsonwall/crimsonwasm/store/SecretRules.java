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

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.Severity;
import com.crimsonwall.crimsonwasm.model.WasmString;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.regex.PatternSyntaxException;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The secret rules of the user, and the ids of built-in rules that the user turned off. The engine
 * has no input for user rules. So these rules run on the extracted strings after the analysis.
 */
public final class SecretRules {

    private static final Logger LOGGER = LogManager.getLogger(SecretRules.class);
    private static final int MAX_FINDINGS_PER_RULE = 100;
    private static final long REGEX_MILLIS = 200;
    private static final long TOTAL_MILLIS_PER_RULE = 5_000;

    /** One user rule. */
    public record Rule(String name, String regex, Severity severity, boolean enabled) {}

    private final Path file;
    private final List<Rule> rules = new ArrayList<>();
    private final Set<String> disabled = new LinkedHashSet<>();
    /** The ids of built-in rules that are off by default and that the user turned on. */
    private final Set<String> enabled = new LinkedHashSet<>();

    /** Goes up on each change, so a cached masker can see that it is old. */
    private int revision;

    public SecretRules(Path home) {
        this.file = home.resolve("rules.xml");
        load();
    }

    /** Returns a number that changes when the rules change. */
    public synchronized int revision() {
        return revision;
    }

    public synchronized List<Rule> rules() {
        return new ArrayList<>(rules);
    }

    public synchronized Set<String> disabledBuiltIn() {
        return new LinkedHashSet<>(disabled);
    }

    /** Returns the ids of the built-in rules that the user turned on. */
    public synchronized Set<String> enabledBuiltIn() {
        return new LinkedHashSet<>(enabled);
    }

    /** Replaces the rules, including the list of built-in rules to turn on, and saves them. */
    public synchronized void set(
            List<Rule> newRules, Set<String> newDisabled, Set<String> newEnabled) {
        enabled.clear();
        enabled.addAll(newEnabled);
        set(newRules, newDisabled);
    }

    /** Returns the built-in secret rules. A rule that the user turned on is enabled. */
    public List<com.crimsonwall.crimsonwasm.analysis.Rule> builtInRules() {
        Set<String> on = enabledBuiltIn();
        return com.crimsonwall.crimsonwasm.analysis.Rule.defaultSecretRules().stream()
                .map(r -> !r.enabled() && on.contains(r.id()) ? r.on() : r)
                .toList();
    }

    /** Returns the enabled user rules in the form that the text scanner uses. */
    public List<com.crimsonwall.crimsonwasm.analysis.Rule> userRules() {
        List<com.crimsonwall.crimsonwasm.analysis.Rule> result = new ArrayList<>();
        for (Rule rule : rules()) {
            if (!rule.enabled()) {
                continue;
            }
            try {
                result.add(
                        new com.crimsonwall.crimsonwasm.analysis.Rule(
                                "user:" + rule.name(),
                                rule.name(),
                                FindingCategory.SECRET,
                                rule.severity(),
                                Pattern.compile(rule.regex()),
                                List.of(),
                                0,
                                true,
                                0,
                                true));
            } catch (PatternSyntaxException e) {
                LOGGER.warn("Secret rule {} is not valid: {}", rule.name(), e.getMessage());
            }
        }
        return result;
    }

    /**
     * Returns the rules that hide text. A built-in rule that the user turned off still hides text.
     */
    public List<com.crimsonwall.crimsonwasm.analysis.Rule> maskRules() {
        List<com.crimsonwall.crimsonwasm.analysis.Rule> result = new ArrayList<>(builtInRules());
        result.addAll(userRules());
        return result;
    }

    /** Replaces all rules and saves them. */
    public synchronized void set(List<Rule> newRules, Set<String> newDisabled) {
        rules.clear();
        rules.addAll(newRules);
        disabled.clear();
        disabled.addAll(newDisabled);
        revision++;
        save();
    }

    /**
     * Parses rule lines. The format of each line is name, TAB, severity, TAB, regex. Empty lines and
     * lines that start with # have no effect.
     *
     * @throws IllegalArgumentException when a line is not valid
     */
    public static List<Rule> parse(String text) {
        List<Rule> result = new ArrayList<>();
        int number = 0;
        for (String line : text.split("\\R")) {
            number++;
            if (line.isBlank() || line.startsWith("#")) {
                continue;
            }
            String[] parts = line.split("\t", 3);
            if (parts.length != 3 || parts[0].isBlank()) {
                throw new IllegalArgumentException("Line " + number + ": use name TAB severity TAB regex");
            }
            try {
                Pattern.compile(parts[2]);
                result.add(
                        new Rule(
                                parts[0].trim(),
                                parts[2],
                                Severity.valueOf(parts[1].trim().toUpperCase(java.util.Locale.ROOT)),
                                true));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Line " + number + ": " + e.getMessage(), e);
            }
        }
        return result;
    }

    /** Returns the findings of the result without the disabled rules, plus the user rule matches. */
    public List<Finding> apply(AnalysisResult result) {
        Set<String> off = disabledBuiltIn();
        List<Finding> findings = new ArrayList<>();
        for (Finding finding : result.findings()) {
            if (!off.contains(finding.ruleId())) {
                findings.add(finding);
            }
        }
        for (Rule rule : rules()) {
            if (rule.enabled()) {
                run(rule, result.strings(), findings);
            }
        }
        return findings;
    }

    private static void run(Rule rule, List<WasmString> strings, List<Finding> out) {
        Pattern pattern;
        try {
            pattern = Pattern.compile(rule.regex());
        } catch (PatternSyntaxException e) {
            LOGGER.warn("Secret rule {} is not valid: {}", rule.name(), e.getMessage());
            return;
        }
        int count = 0;
        long end = System.currentTimeMillis() + TOTAL_MILLIS_PER_RULE;
        for (WasmString string : strings) {
            if (count >= MAX_FINDINGS_PER_RULE || System.currentTimeMillis() > end) {
                return;
            }
            try {
                Matcher matcher =
                        pattern.matcher(RegexDeadline.wrap(string.value(), REGEX_MILLIS));
                while (count < MAX_FINDINGS_PER_RULE && matcher.find()) {
                    if (matcher.group().isEmpty()) {
                        continue;
                    }
                    out.add(finding(rule, string, matcher.start(), matcher.group()));
                    count++;
                }
            } catch (RegexDeadline.TimeoutException | StackOverflowError e) {
                LOGGER.warn("Secret rule {} used too much time", rule.name());
                return;
            }
        }
    }

    private static Finding finding(Rule rule, WasmString string, int start, String match) {
        boolean wide = "utf16le".equalsIgnoreCase(string.encoding());
        String before = string.value().substring(0, start);
        long offset =
                string.offset()
                        + (wide
                                ? 2L * before.length()
                                : before.getBytes(StandardCharsets.UTF_8).length);
        int length = wide ? 2 * match.length() : match.getBytes(StandardCharsets.UTF_8).length;
        return new Finding(
                "user:" + rule.name(),
                FindingCategory.SECRET,
                rule.severity(),
                rule.name(),
                Masker.maskValue(match),
                offset,
                length,
                "User rule");
    }

    private synchronized void load() {
        if (!Files.isRegularFile(file)) {
            return;
        }
        Properties p = new Properties();
        try (InputStream in = Files.newInputStream(file)) {
            p.loadFromXML(in);
        } catch (IOException e) {
            LOGGER.warn("Cannot read the secret rules", e);
            return;
        }
        for (int i = 0; p.containsKey("rule." + i + ".name"); i++) {
            try {
                rules.add(
                        new Rule(
                                p.getProperty("rule." + i + ".name"),
                                p.getProperty("rule." + i + ".regex", ""),
                                Severity.valueOf(p.getProperty("rule." + i + ".severity", "MEDIUM")),
                                Boolean.parseBoolean(p.getProperty("rule." + i + ".enabled", "true"))));
            } catch (IllegalArgumentException e) {
                LOGGER.warn("Skipped a damaged secret rule", e);
            }
        }
        for (String id : p.getProperty("disabled", "").split("\n")) {
            if (!id.isBlank()) {
                disabled.add(id.trim());
            }
        }
        for (String id : p.getProperty("enabled", "").split("\n")) {
            if (!id.isBlank()) {
                enabled.add(id.trim());
            }
        }
    }

    private void save() {
        Properties p = new Properties();
        for (int i = 0; i < rules.size(); i++) {
            Rule r = rules.get(i);
            p.setProperty("rule." + i + ".name", r.name());
            p.setProperty("rule." + i + ".regex", r.regex());
            p.setProperty("rule." + i + ".severity", r.severity().name());
            p.setProperty("rule." + i + ".enabled", String.valueOf(r.enabled()));
        }
        p.setProperty("disabled", String.join("\n", disabled));
        p.setProperty("enabled", String.join("\n", enabled));
        try {
            Files.createDirectories(file.getParent());
            try (OutputStream out = Files.newOutputStream(file)) {
                p.storeToXML(out, "Crimson Wasm secret rules");
            }
        } catch (IOException e) {
            LOGGER.warn("Cannot save the secret rules", e);
        }
    }
}
