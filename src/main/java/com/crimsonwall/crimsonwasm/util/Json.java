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
package com.crimsonwall.crimsonwasm.util;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * A small JSON reader for the rule and opcode files. The add-on has no runtime dependency. Objects
 * become Map, arrays become List, numbers become Double.
 */
public final class Json {

    private static final int MAX_DEPTH = 32;

    private final String text;
    private int pos;

    /** Makes a parser for one text. */
    private Json(String text) {
        this.text = text;
    }

    /**
     * Parses JSON text.
     *
     * @param text the text
     * @return the value
     * @throws IllegalArgumentException when the text is not valid JSON
     */
    public static Object parse(String text) {
        Json json = new Json(text);
        Object value = json.value(0);
        json.space();
        if (json.pos != text.length()) {
            throw json.error();
        }
        return value;
    }

    /**
     * Parses a resource file from the add-on.
     *
     * @param name the file name in the resources folder
     * @return the value
     */
    public static Object resource(String name) {
        String path = "/com/crimsonwall/crimsonwasm/resources/" + name;
        try (InputStream in = Json.class.getResourceAsStream(path)) {
            if (in == null) {
                throw new IllegalStateException("Missing resource " + path);
            }
            return parse(new String(in.readAllBytes(), StandardCharsets.UTF_8));
        } catch (IOException e) {
            throw new IllegalStateException("Cannot read resource " + path, e);
        }
    }

    /** Makes a parse error. */
    private IllegalArgumentException error() {
        return new IllegalArgumentException("Invalid JSON at character " + pos);
    }

    /** Skips white space. */
    private void space() {
        while (pos < text.length() && Character.isWhitespace(text.charAt(pos))) {
            pos++;
        }
    }

    /** Looks at the next character. */
    private char next() {
        space();
        if (pos >= text.length()) {
            throw error();
        }
        return text.charAt(pos);
    }

    /** Reads one required character. */
    private void expect(char c) {
        if (next() != c) {
            throw error();
        }
        pos++;
    }

    /** Reads one value. */
    private Object value(int depth) {
        if (depth > MAX_DEPTH) {
            throw error();
        }
        char c = next();
        if (c == '{') {
            return object(depth);
        }
        if (c == '[') {
            return array(depth);
        }
        if (c == '"') {
            return string();
        }
        if (text.startsWith("true", pos)) {
            pos += 4;
            return Boolean.TRUE;
        }
        if (text.startsWith("false", pos)) {
            pos += 5;
            return Boolean.FALSE;
        }
        if (text.startsWith("null", pos)) {
            pos += 4;
            return null;
        }
        int start = pos;
        while (pos < text.length() && "+-.eE0123456789".indexOf(text.charAt(pos)) >= 0) {
            pos++;
        }
        if (start == pos) {
            throw error();
        }
        return Double.valueOf(text.substring(start, pos));
    }

    /** Reads an object. */
    private Map<String, Object> object(int depth) {
        Map<String, Object> map = new LinkedHashMap<>();
        pos++;
        if (next() == '}') {
            pos++;
            return map;
        }
        while (true) {
            if (next() != '"') {
                throw error();
            }
            String key = string();
            expect(':');
            map.put(key, value(depth + 1));
            if (next() == '}') {
                pos++;
                return map;
            }
            expect(',');
        }
    }

    /** Reads an array. */
    private List<Object> array(int depth) {
        List<Object> list = new ArrayList<>();
        pos++;
        if (next() == ']') {
            pos++;
            return list;
        }
        while (true) {
            list.add(value(depth + 1));
            if (next() == ']') {
                pos++;
                return list;
            }
            expect(',');
        }
    }

    /** Reads a string. */
    private String string() {
        StringBuilder sb = new StringBuilder();
        pos++;
        while (pos < text.length()) {
            char c = text.charAt(pos++);
            if (c == '"') {
                return sb.toString();
            }
            if (c != '\\') {
                sb.append(c);
                continue;
            }
            if (pos >= text.length()) {
                break;
            }
            char e = text.charAt(pos++);
            switch (e) {
                case 'n' -> sb.append('\n');
                case 't' -> sb.append('\t');
                case 'r' -> sb.append('\r');
                case 'b' -> sb.append('\b');
                case 'f' -> sb.append('\f');
                case 'u' -> {
                    if (pos + 4 > text.length()) {
                        throw error();
                    }
                    sb.append((char) Integer.parseInt(text.substring(pos, pos + 4), 16));
                    pos += 4;
                }
                default -> sb.append(e);
            }
        }
        throw error();
    }
}
