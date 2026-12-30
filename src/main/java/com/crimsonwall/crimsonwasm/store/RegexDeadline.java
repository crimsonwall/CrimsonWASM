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

import java.util.concurrent.TimeUnit;

/**
 * A text that stops a slow regular expression. The Java regex engine reads each character through
 * this class, and the class throws an error after the time limit.
 */
public final class RegexDeadline implements CharSequence {

    /** The regex used too much time. */
    public static final class TimeoutException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        TimeoutException() {
            super("Regex matching exceeded the time limit", null, false, false);
        }
    }

    private final CharSequence text;
    private final long deadline;
    private int calls;

    private RegexDeadline(CharSequence text, long deadline) {
        this.text = text;
        this.deadline = deadline;
    }

    /** Returns the text with a time limit that starts now. */
    public static CharSequence wrap(CharSequence text, long timeoutMillis) {
        return new RegexDeadline(
                text, System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(timeoutMillis));
    }

    @Override
    public int length() {
        return text.length();
    }

    @Override
    public char charAt(int index) {
        if ((++calls & 0xFF) == 0 && System.nanoTime() > deadline) {
            throw new TimeoutException();
        }
        return text.charAt(index);
    }

    @Override
    public CharSequence subSequence(int start, int end) {
        return new RegexDeadline(text.subSequence(start, end), deadline);
    }

    @Override
    public String toString() {
        return text.toString();
    }
}
