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

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.Limits;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.model.Severity;
import com.crimsonwall.crimsonwasm.model.WasmString;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.zip.GZIPOutputStream;
import org.parosproxy.paros.network.HttpMessage;

/** Test data. All values are fake and use the CW- or crimson- prefix. */
public final class Fixtures {

    /** A fake secret of 24 characters. */
    public static final String SECRET = "CW-crimson-secret-000001";

    private Fixtures() {}

    /** Returns a small module: the magic, the version and some text. */
    public static byte[] wasm(String text) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(new byte[] {0, 0x61, 0x73, 0x6D, 1, 0, 0, 0});
        out.writeBytes(text.getBytes(StandardCharsets.UTF_8));
        return out.toByteArray();
    }

    /** Returns a module with one passive data segment for each text. */
    public static byte[] dataModule(String... texts) {
        ByteArrayOutputStream body = new ByteArrayOutputStream();
        number(body, texts.length);
        for (String text : texts) {
            byte[] bytes = text.getBytes(StandardCharsets.UTF_8);
            body.write(1);
            number(body, bytes.length);
            body.writeBytes(bytes);
        }
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        out.writeBytes(new byte[] {0, 0x61, 0x73, 0x6D, 1, 0, 0, 0, 11});
        number(out, body.size());
        out.writeBytes(body.toByteArray());
        return out.toByteArray();
    }

    /** Writes an unsigned LEB128 number. */
    private static void number(ByteArrayOutputStream out, long value) {
        long v = value;
        do {
            int part = (int) (v & 0x7F);
            v >>>= 7;
            out.write(v != 0 ? part | 0x80 : part);
        } while (v != 0);
    }

    public static byte[] gzip(byte[] data) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        try (GZIPOutputStream gz = new GZIPOutputStream(out)) {
            gz.write(data);
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
        return out.toByteArray();
    }

    public static HttpMessage message(String url, int status, byte[] body, String... headers) {
        try {
            HttpMessage msg = new HttpMessage();
            msg.setRequestHeader("GET " + url + " HTTP/1.1\r\n\r\n");
            StringBuilder response = new StringBuilder("HTTP/1.1 " + status + " X\r\n");
            for (String header : headers) {
                response.append(header).append("\r\n");
            }
            msg.setResponseHeader(response.append("\r\n").toString());
            msg.setResponseBody(body);
            return msg;
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public static Finding secret(long offset, int length) {
        return new Finding(
                "crimson-rule",
                FindingCategory.SECRET,
                Severity.HIGH,
                "crimson key",
                "CW-c********01",
                offset,
                length,
                "detail with " + SECRET);
    }

    public static AnalysisResult result(
            byte[] data, List<WasmString> strings, List<Finding> findings) {
        return new AnalysisResult(
                "0".repeat(64), data.length, ModuleKind.WASM, 1, false, List.of(), List.of(),
                List.of(), List.of(), 0, new Limits(0, -1), new Limits(0, -1), -1, List.of(),
                "Rust", "test", List.of(), strings, findings, null);
    }
}
