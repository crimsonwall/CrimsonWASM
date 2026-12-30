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
package com.crimsonwall.crimsonwasm;

import java.text.MessageFormat;
import java.util.ResourceBundle;
import org.parosproxy.paros.Constant;

/** Reads UI text. It works inside ZAP and in unit tests. */
public final class Msg {

    private static final String BUNDLE = "com.crimsonwall.crimsonwasm.resources.Messages";

    private Msg() {}

    /**
     * Returns the text of one key.
     *
     * @param key the key without the add-on prefix
     * @param args the values for the placeholders
     * @return the text, or the key when the text is missing
     */
    public static String get(String key, Object... args) {
        String full = "crimsonwasm." + key;
        String pattern;
        if (Constant.messages != null && Constant.messages.containsKey(full)) {
            pattern = Constant.messages.getString(full);
        } else {
            ResourceBundle bundle = ResourceBundle.getBundle(BUNDLE, java.util.Locale.ROOT);
            pattern = bundle.containsKey(full) ? bundle.getString(full) : full;
        }
        return args.length == 0 ? pattern : MessageFormat.format(pattern, args);
    }
}
