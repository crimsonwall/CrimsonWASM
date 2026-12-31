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
import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.WasmString;
import com.crimsonwall.crimsonwasm.parser.Deadline;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Hides secret values in text. It applies all secret rules to each text, so it does not depend on
 * the limited list of findings. It also uses the byte ranges of the secret findings and fixed
 * patterns for well known key formats.
 */
public final class Masker {

    private static final int MAX_SECRET_BYTES = 16 * 1024;

    /** The time budget to apply the rules to one line. */
    private static final long LINE_MILLIS = 2_000;

    private static final String HIDDEN = "********";

    // All repeat counts have limits, so no input can make these patterns slow.
    private static final List<Pattern> KNOWN =
            List.of(
                    Pattern.compile("(?:AKIA|ASIA)[0-9A-Z]{16}"),
                    Pattern.compile("gh[pousr]_[A-Za-z0-9]{20,255}"),
                    Pattern.compile("glpat-[A-Za-z0-9_-]{20,64}"),
                    Pattern.compile("xox[abprs]-[A-Za-z0-9-]{10,200}"),
                    Pattern.compile("(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,200}"),
                    Pattern.compile("AIza[0-9A-Za-z_-]{35}"),
                    Pattern.compile(
                            "eyJ[A-Za-z0-9_-]{5,2000}\\.eyJ[A-Za-z0-9_-]{5,4000}\\.[A-Za-z0-9_-]{5,1000}"),
                    Pattern.compile("(?<=://[^\\s/:@]{0,100}:)[^\\s/@]{1,200}(?=@)"));

    /** A part of a text to hide. Head and tail are the characters that can stay visible. */
    private record Span(int start, int end, int head, int tail) {}

    /** The byte range of one secret finding, with its raw value when the bytes are available. */
    private record Secret(long start, long end, String value, boolean privateKey) {}

    private final List<Secret> secrets = new ArrayList<>();
    private final Set<String> values = new LinkedHashSet<>();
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
        this.rules = rules.stream().filter(Rule::enabled).toList();
        for (Finding finding : findings) {
            if (finding.category() != FindingCategory.SECRET) {
                continue;
            }
            boolean key = PrivateKeyBlock.RULE_ID.equals(finding.ruleId());
            // An old finding covers the header only. Extend it to the full key.
            int length =
                    key
                            ? PrivateKeyBlock.byteLength(data, finding.offset(), finding.length())
                            : finding.length();
            String value = reveal(finding, data);
            if (finding.offset() >= 0 && length > 0) {
                secrets.add(new Secret(finding.offset(), finding.offset() + length, value, key));
            }
            // A key has its own rule, so its header stays visible.
            if (!key && value != null && value.length() >= 4) {
                values.add(value);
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
        for (String value : values) {
            for (int at = text.indexOf(value); at >= 0; at = text.indexOf(value, at + 1)) {
                spans.add(span(at, at + value.length()));
            }
        }
        for (Pattern pattern : KNOWN) {
            Matcher matcher = pattern.matcher(text);
            while (matcher.find()) {
                spans.add(span(matcher.start(), matcher.end()));
            }
        }
        ruleSpans(text, spans);
        return spans.isEmpty() ? text : apply(text, spans);
    }

    /** Makes a span that shows the same characters as {@link #maskValue}. */
    private static Span span(int start, int end) {
        boolean shortValue = end - start < 12;
        return new Span(start, end, shortValue ? 0 : 4, shortValue ? 0 : 2);
    }

    /** Applies the rules to each line. A rule that reaches its limit hides the full line. */
    private void ruleSpans(String text, List<Span> out) {
        int start = 0;
        while (start < text.length()) {
            int newline = text.indexOf('\n', start);
            int end = newline < 0 ? text.length() : newline;
            if (end > start) {
                List<RuleScanner.Range> found =
                        RuleScanner.secretRanges(
                                text.substring(start, end), rules, new Deadline(LINE_MILLIS));
                if (found == null) {
                    out.add(new Span(start, end, 0, 0));
                } else {
                    for (RuleScanner.Range r : found) {
                        if (r.end() > r.start()) {
                            out.add(new Span(start + r.start(), start + r.end(), r.keep(), 0));
                        }
                    }
                }
            }
            start = end + 1;
        }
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
        for (Secret secret : secrets) {
            if (secret.start() >= string.offset() + length || string.offset() >= secret.end()) {
                continue;
            }
            if (secret.privateKey()) {
                // A string that starts inside a key is part of the key body.
                if (string.offset() > secret.start()) {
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
}
