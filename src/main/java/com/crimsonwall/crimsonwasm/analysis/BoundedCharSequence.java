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

/**
 * A CharSequence that fails after a set number of reads or after the time budget. This stops a slow
 * regular expression.
 */
public final class BoundedCharSequence implements CharSequence {

    /** Signals that a regular expression used all of its budget. */
    public static final class LimitException extends RuntimeException {
        private static final long serialVersionUID = 1L;

        /** Makes the signal without a stack trace. */
        LimitException() {
            super("regular expression limit", null, false, false);
        }
    }

    private final String delegate;
    private final Deadline deadline;
    private long remaining;

    /**
     * Makes a bounded view.
     *
     * @param delegate the text
     * @param reads the number of permitted reads
     * @param deadline the time budget
     */
    public BoundedCharSequence(String delegate, long reads, Deadline deadline) {
        this.delegate = delegate;
        this.remaining = reads;
        this.deadline = deadline;
    }

    @Override
    public int length() {
        return delegate.length();
    }

    @Override
    public char charAt(int index) {
        if (--remaining < 0 || ((remaining & 4095) == 0 && deadline.expired())) {
            throw new LimitException();
        }
        return delegate.charAt(index);
    }

    @Override
    public CharSequence subSequence(int start, int end) {
        return delegate.substring(start, end);
    }

    @Override
    public String toString() {
        return delegate;
    }
}
