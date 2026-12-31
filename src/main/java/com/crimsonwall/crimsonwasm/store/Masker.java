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

import com.crimsonwall.crimsonwasm.analysis.PrivateKeyBlock;
import com.crimsonwall.crimsonwasm.analysis.Rule;
import com.crimsonwall.crimsonwasm.analysis.RuleScanner;
import com.crimsonwall.crimsonwasm.analysis.StringExtractor;
import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.Severity;
import com.crimsonwall.crimsonwasm.model.WasmString;
import com.crimsonwall.crimsonwasm.parser.Deadline;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.BitSet;
import java.util.Comparator;
import java.util.List;
import java.util.function.BiConsumer;
import java.util.regex.MatchResult;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Hides secret values in text. First, it reads all text of the module and collects every secret
 * value. Then it hides these values in each text, also where no rule matches. It also applies all
 * secret rules and fixed patterns to each text. It does not depend on the limited list of findings.
 * A masker does not change after its construction, so many threads can use it.
 */
public final class Masker {

    private static final int MAX_SECRET_BYTES = 16 * 1024;

    /** The time budget to apply the rules to one line. */
    private static final long LINE_MILLIS = 2_000;

    private static final String HIDDEN = "********";

    /** The time budget to read all strings of one module. */
    private static final long READ_MILLIS = 30_000;

    private static final Pattern BASE64 = Pattern.compile("[A-Za-z0-9+/]{24,4096}+={0,2}");

    // All repeat counts have limits, so no input can make these patterns slow. The keywords are a
    // fast filter, because some of these patterns are slow on long texts.
    private static final List<Rule> KNOWN =
            List.of(
                    known("(?:AKIA|ASIA)[0-9A-Z]{16}", "akia", "asia"),
                    known("gh[pousr]_[A-Za-z0-9]{20,255}", "ghp_", "gho_", "ghu_", "ghs_", "ghr_"),
                    known("glpat-[A-Za-z0-9_-]{20,64}", "glpat-"),
                    known("xox[abprs]-[A-Za-z0-9-]{10,200}", "xox"),
                    known("(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,200}", "_live_", "_test_"),
                    known("AIza[0-9A-Za-z_-]{35}", "aiza"),
                    known(
                            "eyJ[A-Za-z0-9_-]{5,2000}\\.eyJ[A-Za-z0-9_-]{5,4000}\\.[A-Za-z0-9_-]{5,1000}",
                            "eyj"),
                    known("(?<=://[^\\s/:@]{0,100}:)[^\\s/@]{1,200}(?=@)", "://"));

    /** Makes a rule for one well known key format. */
    private static Rule known(String pattern, String... keywords) {
        return new Rule(
                "known",
                "known",
                FindingCategory.SECRET,
                Severity.HIGH,
                Pattern.compile(pattern),
                List.of(keywords),
                0,
                true,
                0,
                true);
    }

    /** A part of a text to hide. Head and tail are the characters that can stay visible. */
    private record Span(int start, int end, int head, int tail) {}

    /** The byte range of one secret, with its raw value when the bytes are available. */
    private record Secret(long start, long end, String value, boolean privateKey) {}

    /** Sorted by start. */
    private final List<Secret> secrets = new ArrayList<>();

    /** The largest end of all secrets up to each index. It limits the range search. */
    private final long[] reach;

    private final SecretValues values = new SecretValues();
    private final List<Rule> rules;

    /**
     * Creates a masker with the built-in rules.
     *
     * @param findings the findings of the module
     * @param data the module bytes, or null when they are not available
     */
    public Masker(List<Finding> findings, byte[] data) {
        this(findings, data, Rule.defaultSecretRules());
    }

    /**
     * Creates a masker.
     *
     * @param findings the findings of the module
     * @param data the module bytes, or null when they are not available
     * @param rules the secret rules that hide text
     */
    public Masker(List<Finding> findings, byte[] data, List<Rule> rules) {
        this(findings, data, rules, List.of());
    }

    /**
     * Creates a masker. This reads all text of the module, so do not call it on the Swing thread
     * with data.
     *
     * @param findings the findings of the module
     * @param data the module bytes, or null when they are not available
     * @param rules the secret rules that hide text
     * @param strings the extracted strings of the module, can be empty
     */
    public Masker(List<Finding> findings, byte[] data, List<Rule> rules, List<WasmString> strings) {
        // A private key has its own byte scan and text scan.
        this.rules =
                rules.stream()
                        .filter(Rule::enabled)
                        .filter(r -> !PrivateKeyBlock.RULE_ID.equals(r.id()))
                        .toList();
        for (Finding finding : findings) {
            if (finding.category() != FindingCategory.SECRET) {
                continue;
            }
            boolean key = PrivateKeyBlock.RULE_ID.equals(finding.ruleId());
            // The byte scan below finds every key, so a key finding is only for missing bytes.
            if (key && data != null) {
                continue;
            }
            String value = reveal(finding, data);
            if (finding.offset() >= 0 && finding.length() > 0) {
                secrets.add(
                        new Secret(
                                finding.offset(), finding.offset() + finding.length(), value, key));
            }
            // A key has its own rule, so its header stays visible.
            if (!key) {
                values.add(value, false);
            }
        }
        for (PrivateKeyBlock.FileRange range : PrivateKeyBlock.fileRanges(data)) {
            secrets.add(new Secret(range.start(), range.end(), null, true));
            PrivateKeyBlock.bodyLines(data, range).forEach(line -> values.add(line, true));
        }
        secrets.sort(Comparator.comparingLong(Secret::start));
        reach = new long[secrets.size()];
        long end = 0;
        for (int i = 0; i < reach.length; i++) {
            end = Math.max(end, secrets.get(i).end());
            reach[i] = end;
        }
        collect(moduleText(data, strings));
    }

    /** Joins all text of the module, one string on each line. */
    private static String moduleText(byte[] data, List<WasmString> strings) {
        StringBuilder sb = new StringBuilder();
        for (WasmString s : strings) {
            sb.append(s.value()).append('\n');
        }
        if (data != null) {
            // The string list has a limit, so read the bytes also.
            Deadline deadline = new Deadline(READ_MILLIS);
            StringExtractor.Sink sink =
                    (value, offset, encoding) -> sb.append(value).append('\n');
            StringExtractor.utf8(data, 0, data.length, SecretValues.MIN_LENGTH, deadline, sink);
            StringExtractor.utf16(data, 0, data.length, SecretValues.MIN_LENGTH, deadline, sink);
        }
        return sb.toString();
    }

    /** Stores the value of each secret in the module text. */
    private void collect(String text) {
        List<Span> spans = new ArrayList<>();
        // A rule that reaches its limit gives no value. The mask step then hides that line.
        ruleSpans(text, rules, false, spans);
        ruleSpans(text, KNOWN, false, spans);
        for (Span s : spans) {
            values.add(text.substring(s.start(), s.end()), false);
        }
        base64(
                text,
                (run, secretValues) -> {
                    values.add(run.group(), false);
                    secretValues.forEach(v -> values.add(v, false));
                });
    }

    /**
     * Finds each Base64 run that holds a secret. Gives the run and the decoded secret values to the
     * consumer.
     */
    private void base64(String text, BiConsumer<MatchResult, List<String>> found) {
        if (text.length() < 24) {
            return;
        }
        Matcher runs = BASE64.matcher(text);
        while (runs.find()) {
            String decoded = RuleScanner.decodeBase64(runs.group());
            if (decoded == null) {
                continue;
            }
            List<Span> spans = new ArrayList<>();
            ruleSpans(decoded, rules, true, spans);
            ruleSpans(decoded, KNOWN, true, spans);
            List<PrivateKeyBlock.Block> keys = PrivateKeyBlock.bodies(decoded);
            if (!spans.isEmpty() || !keys.isEmpty()) {
                List<String> secretValues = new ArrayList<>();
                spans.forEach(s -> secretValues.add(decoded.substring(s.start(), s.end())));
                found.accept(runs.toMatchResult(), secretValues);
            }
        }
    }

    /**
     * Reads the raw value of a finding from the module bytes. It detects UTF-16LE text.
     *
     * @return the value, or null when the finding has no valid range
     */
    public static String reveal(Finding finding, byte[] data) {
        long offset = finding.offset();
        int length = finding.length();
        if (data == null || offset < 0 || length <= 0 || offset + length > data.length) {
            return null;
        }
        int start = (int) offset;
        int size = Math.min(length, MAX_SECRET_BYTES);
        boolean wide = size >= 4 && size % 2 == 0;
        for (int i = 1; wide && i < Math.min(size, 16); i += 2) {
            wide = data[start + i] == 0 && data[start + i - 1] != 0;
        }
        return new String(
                data, start, size, wide ? StandardCharsets.UTF_16LE : StandardCharsets.UTF_8);
    }

    /** Returns the masked form of one value. */
    public static String maskValue(String value) {
        if (value == null || value.isEmpty()) {
            return "";
        }
        if (value.length() < 12) {
            return "********";
        }
        return value.substring(0, 4) + "********" + value.substring(value.length() - 2);
    }

    /** Returns the text with all secret values masked. */
    public String mask(String text) {
        if (text == null || text.isEmpty()) {
            return text == null ? "" : text;
        }
        // Find all parts on the original text. One replacement cannot then break another match.
        List<Span> spans = new ArrayList<>();
        for (PrivateKeyBlock.Block block : PrivateKeyBlock.bodies(text)) {
            spans.add(new Span(block.start(), block.end(), 0, 0));
        }
        values.find(
                text,
                (at, value) ->
                        spans.add(
                                values.hidesAll(value)
                                        ? new Span(at, at + value.length(), 0, 0)
                                        : span(at, at + value.length())));
        List<Span> known = new ArrayList<>();
        ruleSpans(text, KNOWN, true, known);
        known.forEach(s -> spans.add(span(s.start(), s.end())));
        ruleSpans(text, rules, true, spans);
        base64(text, (run, decoded) -> spans.add(new Span(run.start(), run.end(), 0, 0)));
        return spans.isEmpty() ? text : apply(text, spans);
    }

    /** Makes a span that shows the same characters as {@link #maskValue}. */
    private static Span span(int start, int end) {
        boolean shortValue = end - start < 12;
        return new Span(start, end, shortValue ? 0 : 4, shortValue ? 0 : 2);
    }

    /**
     * Applies rules to each line that holds a keyword. A rule that reaches its limit hides the full
     * line, when hideOnLimit is true.
     */
    private static void ruleSpans(
            String text, List<Rule> rules, boolean hideOnLimit, List<Span> out) {
        // Change one character at a time, so the positions stay the same.
        char[] chars = text.toCharArray();
        for (int i = 0; i < chars.length; i++) {
            chars[i] = Character.toLowerCase(chars[i]);
        }
        String lower = new String(chars);
        for (Rule rule : rules) {
            BitSet starts = lineStarts(text, lower, rule.keywords());
            for (int start = starts.nextSetBit(0); start >= 0; start = starts.nextSetBit(start + 1)) {
                int newline = text.indexOf('\n', start);
                int end = newline < 0 ? text.length() : newline;
                List<RuleScanner.Range> found =
                        RuleScanner.ruleRanges(
                                rule, text.substring(start, end), new Deadline(LINE_MILLIS));
                if (found == null) {
                    if (hideOnLimit) {
                        out.add(new Span(start, end, 0, 0));
                    }
                    continue;
                }
                for (RuleScanner.Range r : found) {
                    if (r.end() > r.start()) {
                        out.add(new Span(start + r.start(), start + r.end(), r.keep(), 0));
                    }
                }
            }
        }
    }

    /** Returns the start of each line that holds a keyword. No keyword means every line. */
    private static BitSet lineStarts(String text, String lower, List<String> keywords) {
        BitSet starts = new BitSet();
        if (keywords.isEmpty()) {
            for (int at = 0; at < text.length(); ) {
                int newline = text.indexOf('\n', at);
                if (newline != at) {
                    starts.set(at);
                }
                at = newline < 0 ? text.length() : newline + 1;
            }
            return starts;
        }
        for (String word : keywords) {
            int at = lower.indexOf(word);
            while (at >= 0) {
                starts.set(lower.lastIndexOf('\n', at) + 1);
                int newline = lower.indexOf('\n', at);
                at = newline < 0 ? -1 : lower.indexOf(word, newline + 1);
            }
        }
        return starts;
    }

    /** Joins spans that overlap, then replaces each joined span one time. */
    private static String apply(String text, List<Span> spans) {
        spans.sort(Comparator.comparingInt(Span::start));
        StringBuilder sb = new StringBuilder(text.length());
        int copied = 0;
        int i = 0;
        while (i < spans.size()) {
            Span first = spans.get(i++);
            int end = first.end();
            // The hidden part starts at "from" and stops at "to". The rest stays visible.
            int from = first.start() + first.head();
            int to = first.end() - first.tail();
            while (i < spans.size() && spans.get(i).start() < end) {
                Span s = spans.get(i++);
                end = Math.max(end, s.end());
                from = Math.min(from, s.start() + s.head());
                to = Math.max(to, s.end() - s.tail());
            }
            sb.append(text, copied, from).append(HIDDEN).append(text, to, end);
            copied = end;
        }
        return sb.append(text, copied, text.length()).toString();
    }

    /**
     * Masks one extracted string. It masks the whole string when the string overlaps a secret range
     * and the secret value is not visible in it. This covers cut values and key bodies.
     */
    public String mask(WasmString string) {
        String text = string.value();
        String result = mask(text);
        long length =
                "utf16le".equalsIgnoreCase(string.encoding())
                        ? 2L * text.length()
                        : text.getBytes(StandardCharsets.UTF_8).length;
        long from = string.offset();
        long to = from + length;
        // Go back from the last secret that starts before the end of the string.
        for (int i = firstAtOrAfter(to) - 1; i >= 0 && reach[i] > from; i--) {
            Secret secret = secrets.get(i);
            if (from >= secret.end()) {
                continue;
            }
            if (secret.privateKey()) {
                // A string that starts inside a key is part of the key body.
                if (from > secret.start()) {
                    // The END line is not secret. It tells a later pass where the key stops.
                    int end = text.indexOf("-----END");
                    return end < 0 ? HIDDEN : HIDDEN + mask(text.substring(end));
                }
            } else if (secret.value() == null
                    ? result.equals(text)
                    : !text.contains(secret.value())) {
                return maskValue(text);
            }
        }
        return result;
    }

    /** Returns the index of the first secret that starts at or after the offset. */
    private int firstAtOrAfter(long offset) {
        int low = 0;
        int high = secrets.size();
        while (low < high) {
            int middle = (low + high) >>> 1;
            if (secrets.get(middle).start() < offset) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }
        return low;
    }
}
