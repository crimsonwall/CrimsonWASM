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

import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.Severity;
import com.crimsonwall.crimsonwasm.parser.Deadline;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/** Applies secret and debug rules to extracted strings. Secret values never leave unmasked. */
public final class RuleScanner {

    private static final int PER_SECRET_RULE = 100;
    private static final int PER_DEBUG_RULE = 20;
    private static final int PER_STRING = 50;
    private static final int MAX_BASE64 = 5_000;
    private static final int MAX_TEXT = 200;
    private static final Pattern BASE64 = Pattern.compile("[A-Za-z0-9+/]{24,4096}+={0,2}");

    private final List<Rule> secrets;
    /** Rules that hide text but give no findings here. These are the user rules. */
    private final List<Rule> maskOnly;

    private final List<Rule> debug;
    private final Deadline deadline;
    private final List<Finding> findings = new ArrayList<>();
    private final Set<String> seen = new HashSet<>();
    private final Map<String, Integer> counts = new HashMap<>();
    private int decoded;
    private boolean limited;

    /**
     * Makes a scanner.
     *
     * @param secrets the secret rules
     * @param deadline the time budget
     */
    public RuleScanner(List<Rule> secrets, Deadline deadline) {
        this(secrets, deadline, List.of());
    }

    /**
     * Makes a scanner that also hides the matches of more rules. These rules give no findings.
     *
     * @param secrets the secret rules
     * @param deadline the time budget
     * @param maskOnly the rules that only hide text
     */
    public RuleScanner(List<Rule> secrets, Deadline deadline, List<Rule> maskOnly) {
        this.maskOnly = maskOnly.stream().filter(Rule::enabled).toList();
        this.secrets = secrets.stream().filter(Rule::enabled).toList();
        this.debug = Rule.defaultDebugRules().stream().filter(Rule::enabled).toList();
        this.deadline = deadline;
    }

    /**
     * Gets the findings.
     *
     * @return the list
     */
    public List<Finding> findings() {
        return findings;
    }

    /**
     * Returns true when a regular expression reached its limit.
     *
     * @return true if results can be incomplete
     */
    public boolean limited() {
        return limited;
    }

    /**
     * Masks a secret value. Keeps a few first characters to help the tester.
     *
     * @param value the secret
     * @return the masked text
     */
    public static String mask(String value) {
        int keep = Math.min(4, value.length() / 4);
        return value.substring(0, keep) + "****";
    }

    /** A part of a text to hide. Keep is the number of first characters that stay visible. */
    public record Range(int start, int end, int keep) {}

    /**
     * Finds the matches of one rule in one line. The maskers use this for each text that they show.
     * A private key range covers the key body only.
     *
     * @param rule the rule
     * @param line the text
     * @param deadline the time budget
     * @return the ranges, or null when the rule reached its limit
     */
    public static List<Range> ruleRanges(Rule rule, String line, Deadline deadline) {
        List<Range> list = new ArrayList<>();
        try {
            Matcher m = matcher(rule.pattern(), line, deadline);
            while (m.find()) {
                if (rule.entropy() > 0 && entropy(m.group()) < rule.entropy()) {
                    continue;
                }
                if (PrivateKeyBlock.RULE_ID.equals(rule.id())) {
                    list.add(new Range(m.end(), PrivateKeyBlock.bodyEnd(line, m.end()), 0));
                } else if (!rule.mask()) {
                    // The rule shows its match. Text after the match can be secret.
                    list.add(new Range(m.end(), line.length(), 0));
                    break;
                } else {
                    int from = m.start(rule.group());
                    int to = m.end(rule.group());
                    // A password in a group shows no characters.
                    int keep = rule.group() == 0 ? Math.min(4, (to - from) / 4) : 0;
                    list.add(new Range(from, to, keep));
                }
            }
        } catch (BoundedCharSequence.LimitException | StackOverflowError e) {
            return null;
        }
        return list;
    }

    /**
     * Decodes one Base64 run. Returns null when the run does not hold readable text.
     *
     * @param run the Base64 characters
     * @return the text, or null
     */
    public static String decodeBase64(String run) {
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(run.substring(0, run.length() & ~3));
        } catch (IllegalArgumentException e) {
            return null;
        }
        long printable = 0;
        for (byte b : bytes) {
            printable += b >= 0x20 && b < 0x7F || b == '\n' || b == '\r' ? 1 : 0;
        }
        return printable * 10 < bytes.length * 9L
                ? null
                : new String(bytes, StandardCharsets.US_ASCII);
    }

    /** Finds the secret parts of a text. Returns null when a pattern reached its limit. */
    private List<Range> ranges(String text, String lower) {
        List<Range> list = new ArrayList<>();
        List<Rule> all = new ArrayList<>(secrets);
        all.addAll(maskOnly);
        for (Rule rule : all) {
            if (!wanted(rule, lower)) {
                continue;
            }
            List<Range> found = ruleRanges(rule, text, deadline);
            if (found == null) {
                limited = true;
                return null;
            }
            list.addAll(found);
        }
        list.sort(java.util.Comparator.comparingInt(Range::start));
        List<Range> merged = new ArrayList<>();
        for (Range r : list) {
            Range last = merged.isEmpty() ? null : merged.get(merged.size() - 1);
            if (last != null && r.start() < last.end()) {
                int keep = Math.min(last.keep(), r.start() - last.start() + r.keep());
                merged.set(
                        merged.size() - 1,
                        new Range(last.start(), Math.max(last.end(), r.end()), keep));
            } else {
                merged.add(r);
            }
        }
        return merged;
    }

    /** Copies a part of a text and hides the secret ranges. */
    private static String masked(String text, List<Range> ranges, int from, int to) {
        if (ranges == null) {
            return "(text hidden)";
        }
        StringBuilder sb = new StringBuilder();
        int at = from;
        for (Range r : ranges) {
            if (r.end() <= from || r.start() >= to || r.start() == r.end()) {
                continue;
            }
            if (r.start() > at) {
                sb.append(text, at, r.start());
            }
            int visible = Math.min(to, r.start() + r.keep());
            if (visible > at) {
                sb.append(text, Math.max(at, r.start()), visible);
            }
            sb.append("****");
            at = Math.min(to, r.end());
        }
        return sb.append(text, at, to).toString();
    }

    /**
     * Masks all secrets in a text.
     *
     * @param text the text
     * @return the safe text
     */
    public String redact(String text) {
        return masked(text, ranges(text, text.toLowerCase(Locale.ROOT)), 0, text.length());
    }

    /**
     * Returns true when an enabled secret rule matches the text.
     *
     * @param text the text
     * @return true for a secret
     */
    boolean hasSecret(String text) {
        List<Range> found = ranges(text, text.toLowerCase(Locale.ROOT));
        return found != null && !found.isEmpty();
    }

    /**
     * Scans one string.
     *
     * @param value the text
     * @param offset the file offset of the text
     * @param section the section name
     * @param encoding the text encoding
     */
    public void scan(String value, long offset, String section, String encoding) {
        String lower = value.toLowerCase(Locale.ROOT);
        for (Rule rule : secrets) {
            apply(rule, value, lower, offset, section, encoding);
        }
        for (Rule rule : debug) {
            apply(rule, value, lower, offset, section, encoding);
        }
        if (value.length() >= 24 && decoded < MAX_BASE64) {
            base64(value, offset, section, encoding);
        }
    }

    /** Applies the keyword filter. */
    private static boolean wanted(Rule rule, String lower) {
        if (rule.keywords().isEmpty()) {
            return true;
        }
        for (String word : rule.keywords()) {
            if (lower.contains(word)) {
                return true;
            }
        }
        return false;
    }

    /** Makes a matcher with a read limit. */
    private static Matcher matcher(Pattern pattern, String value, Deadline deadline) {
        long reads = 200_000L + 200L * value.length();
        return pattern.matcher(new BoundedCharSequence(value, reads, deadline));
    }

    /** Gets the entropy in bits for each character. */
    private static double entropy(String value) {
        Map<Character, Integer> chars = new HashMap<>();
        for (char c : value.toCharArray()) {
            chars.merge(c, 1, Integer::sum);
        }
        double sum = 0;
        for (int n : chars.values()) {
            double p = (double) n / value.length();
            sum -= p * Math.log(p) / Math.log(2);
        }
        return sum;
    }

    /** Gets the number of file bytes for a text. */
    private static int byteLength(String text, String encoding) {
        if ("utf16le".equals(encoding)) {
            return text.length() * 2;
        }
        return text.getBytes(StandardCharsets.UTF_8).length;
    }

    /** Cuts a long text. */
    private static String shorten(String text) {
        return text.length() > MAX_TEXT ? text.substring(0, MAX_TEXT) + "..." : text;
    }

    /** Applies one rule to one string. */
    private void apply(
            Rule rule,
            String value,
            String lower,
            long offset,
            String section,
            String encoding) {
        int limit = rule.category() == FindingCategory.SECRET ? PER_SECRET_RULE : PER_DEBUG_RULE;
        if (counts.getOrDefault(rule.id(), 0) >= limit || !wanted(rule, lower)) {
            return;
        }
        try {
            Matcher m = matcher(rule.pattern(), value, deadline);
            List<Range> hidden = null;
            boolean computed = false;
            for (int hits = 0; hits < PER_STRING && m.find(); hits++) {
                String match = m.group();
                if (rule.entropy() > 0 && entropy(match) < rule.entropy()) {
                    continue;
                }
                if (!computed) {
                    // Find the secrets one time, on the full string. A cut cannot expose a part.
                    hidden = ranges(value, lower);
                    computed = true;
                }
                long at = offset + byteLength(value.substring(0, m.start()), encoding);
                String evidence = shorten(masked(value, hidden, m.start(), m.end()));
                String detail = "Section " + section + ", " + encoding + " text.";
                if (rule.category() != FindingCategory.SECRET) {
                    int from = Math.max(0, m.start() - 60);
                    int to = Math.min(value.length(), m.end() + 60);
                    detail += " Context: " + shorten(masked(value, hidden, from, to));
                }
                add(
                        rule.id(),
                        // All private keys have the same header, so the offset tells them apart.
                        PrivateKeyBlock.RULE_ID.equals(rule.id()) ? match + at : match,
                        new Finding(
                                rule.id(),
                                rule.category(),
                                rule.severity(),
                                rule.title(),
                                evidence,
                                at,
                                byteLength(match, encoding),
                                detail),
                        limit);
            }
        } catch (BoundedCharSequence.LimitException | StackOverflowError e) {
            limited = true;
        }
    }

    /** Decodes Base64 text one time and applies the secret rules. */
    private void base64(String value, long offset, String section, String encoding) {
        try {
            Matcher m = matcher(BASE64, value, deadline);
            for (int hits = 0; hits < 5 && m.find() && decoded < MAX_BASE64; hits++) {
                String run = m.group();
                run = run.substring(0, run.length() & ~3);
                decoded++;
                String text = decodeBase64(run);
                if (text == null) {
                    continue;
                }
                String lower = text.toLowerCase(Locale.ROOT);
                for (Rule rule : secrets) {
                    if (!wanted(rule, lower) || rule.entropy() > 0) {
                        continue;
                    }
                    Matcher found = matcher(rule.pattern(), text, deadline);
                    if (found.find()) {
                        String secret = found.group(rule.group());
                        add(
                                rule.id(),
                                found.group(),
                                new Finding(
                                        rule.id(),
                                        rule.category(),
                                        rule.severity(),
                                        rule.title(),
                                        rule.mask() ? mask(secret) : shorten(found.group()),
                                        offset
                                                + byteLength(
                                                        value.substring(0, m.start()), encoding),
                                        byteLength(run, encoding),
                                        "Section " + section + ", found in Base64 text."),
                                PER_SECRET_RULE);
                    }
                }
            }
        } catch (BoundedCharSequence.LimitException | StackOverflowError e) {
            limited = true;
        }
    }

    /** Keeps a finding one time, up to the limit. */
    private void add(String rule, String key, Finding finding, int limit) {
        int count = counts.getOrDefault(rule, 0);
        if (count < limit && seen.add(rule + '\0' + key)) {
            counts.put(rule, count + 1);
            findings.add(finding);
        }
    }

    /**
     * Adds a finding that does not come from a text rule.
     *
     * @param id the rule id
     * @param category the category
     * @param severity the severity
     * @param title the title
     * @param evidence the evidence, which the method masks
     * @param offset the file offset, or -1
     * @param length the byte length, or -1
     * @param detail the description
     */
    public void add(
            String id,
            FindingCategory category,
            Severity severity,
            String title,
            String evidence,
            long offset,
            int length,
            String detail) {
        String safe = shorten(redact(evidence));
        String description = redact(detail);
        if (description.length() > 5 * MAX_TEXT) {
            description = description.substring(0, 5 * MAX_TEXT) + "...";
        }
        add(
                id,
                safe + offset,
                new Finding(
                        id, category, severity, redact(title), safe, offset, length, description),
                PER_SECRET_RULE);
    }
}
