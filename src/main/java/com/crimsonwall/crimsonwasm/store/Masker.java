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

import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.WasmString;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Hides secret values in text. It uses the byte ranges of the secret findings. It also uses fixed
 * patterns for well known key formats, so a missed finding does not show a key.
 */
public final class Masker {

    private static final int MAX_SECRET_BYTES = 16 * 1024;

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
                    Pattern.compile(
                            "-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----[A-Za-z0-9+/=\\s\\\\]{0,8000}"),
                    Pattern.compile("(?<=://[^\\s/:@]{0,100}:)[^\\s/@]{1,200}(?=@)"));

    private final List<Finding> secrets = new ArrayList<>();
    private final Set<String> values = new LinkedHashSet<>();

    /**
     * Creates a masker.
     *
     * @param findings the findings of the module
     * @param data the module bytes, or null when they are not available
     */
    public Masker(List<Finding> findings, byte[] data) {
        for (Finding finding : findings) {
            if (finding.category() != FindingCategory.SECRET) {
                continue;
            }
            secrets.add(finding);
            String value = reveal(finding, data);
            if (value != null && value.length() >= 4) {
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

    /** Returns the text with all known secret values masked. */
    public String mask(String text) {
        if (text == null || text.isEmpty()) {
            return text == null ? "" : text;
        }
        String result = text;
        for (String value : values) {
            result = result.replace(value, maskValue(value));
        }
        for (Pattern pattern : KNOWN) {
            Matcher matcher = pattern.matcher(result);
            if (!matcher.find()) {
                continue;
            }
            StringBuilder sb = new StringBuilder(result.length());
            do {
                matcher.appendReplacement(
                        sb, Matcher.quoteReplacement(maskValue(matcher.group())));
            } while (matcher.find());
            matcher.appendTail(sb);
            result = sb.toString();
        }
        return result;
    }

    /**
     * Masks one extracted string. It masks the whole string when the string overlaps a secret range
     * and the secret value is not visible in it. This covers cut values.
     */
    public String mask(WasmString string) {
        String text = string.value();
        String result = mask(text);
        if (!result.equals(text)) {
            return result;
        }
        long length =
                "utf16le".equalsIgnoreCase(string.encoding())
                        ? 2L * text.length()
                        : text.getBytes(StandardCharsets.UTF_8).length;
        for (Finding finding : secrets) {
            if (finding.offset() >= 0
                    && finding.offset() < string.offset() + length
                    && string.offset() < finding.offset() + finding.length()) {
                return maskValue(text);
            }
        }
        return result;
    }
}
