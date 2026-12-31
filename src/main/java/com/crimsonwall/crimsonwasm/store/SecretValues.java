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

import java.util.Collections;
import java.util.HashMap;
import java.util.Map;
import java.util.TreeSet;
import java.util.function.BiConsumer;

/**
 * A set of secret values. It finds every occurrence of every value in a text. The cost does not
 * increase with the number of values.
 */
final class SecretValues {

    /** A shorter value is not used, because it matches too much other text. */
    static final int MIN_LENGTH = 4;

    /** The value tells if the mask hides all characters of the secret. */
    private final Map<String, Boolean> values = new HashMap<>();

    /** The value lengths, longest first, for each group of first characters. */
    private final Map<Long, TreeSet<Integer>> lengths = new HashMap<>();

    /** Adds one value. A value that hides all characters keeps that property. */
    void add(String value, boolean hideAll) {
        if (value == null || value.length() < MIN_LENGTH) {
            return;
        }
        values.merge(value, hideAll, Boolean::logicalOr);
        lengths.computeIfAbsent(key(value, 0), k -> new TreeSet<>(Collections.reverseOrder()))
                .add(value.length());
    }

    /** Packs the first characters at a position into one number. */
    private static long key(String text, int at) {
        long key = 0;
        for (int i = at; i < at + MIN_LENGTH; i++) {
            key = key << 16 | text.charAt(i);
        }
        return key;
    }

    /**
     * Calls the consumer for the longest value at each position of the text. The first argument is
     * the start and the second argument is the value.
     */
    void find(String text, BiConsumer<Integer, String> found) {
        if (values.isEmpty()) {
            return;
        }
        for (int at = 0; at + MIN_LENGTH <= text.length(); at++) {
            TreeSet<Integer> sizes = lengths.get(key(text, at));
            if (sizes == null) {
                continue;
            }
            for (int size : sizes) {
                if (at + size <= text.length()) {
                    String part = text.substring(at, at + size);
                    if (values.containsKey(part)) {
                        found.accept(at, part);
                        break;
                    }
                }
            }
        }
    }

    /** Tells if the mask hides all characters of this value. */
    boolean hidesAll(String value) {
        return values.getOrDefault(value, false);
    }

}
