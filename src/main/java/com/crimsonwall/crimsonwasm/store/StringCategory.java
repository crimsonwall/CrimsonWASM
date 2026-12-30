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

import java.util.regex.Pattern;

/**
 * The categories for the string filter. Each pattern has repeat limits, so it stays fast. The check
 * reads the first part of long strings only.
 */
public enum StringCategory {
    URL("(?i)\\b(?:https?|wss?|ftp)://"),
    HOST("(?i)\\b[a-z0-9-]{1,63}(?:\\.[a-z0-9-]{1,63}){0,6}\\.(?:com|net|org|io|dev|app|local|internal|lan|corp)\\b"),
    IP_ADDRESS("\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b"),
    EMAIL("[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63}){1,6}"),
    FILE_PATH("(?:/(?:home|Users|usr|var|opt|etc|tmp|root|src)/|[A-Za-z]:\\\\|\\.(?:rs|c|cpp|h|go|ts|cs)\\b)"),
    SQL("(?i)\\b(?:select\\s.{1,200}\\sfrom|insert\\s+into|update\\s.{1,100}\\sset|delete\\s+from|create\\s+table)\\b"),
    API_ROUTE("(?i)(?:^|[\"' ])/(?:api|v\\d|graphql|rest|admin|auth)(?:/|\\b)"),
    VERSION("\\bv?\\d{1,4}\\.\\d{1,4}\\.\\d{1,6}\\b");

    private static final int MAX_LENGTH = 2_000;

    private final Pattern pattern;

    StringCategory(String regex) {
        pattern = Pattern.compile(regex);
    }

    public boolean matches(String value) {
        String text = value.length() > MAX_LENGTH ? value.substring(0, MAX_LENGTH) : value;
        return pattern.matcher(text).find();
    }
}
