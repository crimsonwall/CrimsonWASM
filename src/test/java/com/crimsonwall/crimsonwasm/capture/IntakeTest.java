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
package com.crimsonwall.crimsonwasm.capture;

import com.crimsonwall.crimsonwasm.Fixtures;
import static org.junit.jupiter.api.Assertions.assertFalse;
import java.util.List;
import org.zaproxy.zap.network.HttpEncodingGzip;
import org.zaproxy.zap.network.HttpEncoding;
import static com.crimsonwall.crimsonwasm.Fixtures.gzip;
import static com.crimsonwall.crimsonwasm.Fixtures.message;
import static com.crimsonwall.crimsonwasm.Fixtures.wasm;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

class IntakeTest {

    private static final String URL = "https://crimsonwall.com/crimson-app.wasm";

    private static CaptureJob probe(HttpMessage msg) {
        return Intake.probe(msg, 1, "test", u -> false);
    }

    @Test
    void takesWasmByMagicOnly() {
        byte[] data = wasm("crimson");
        CaptureJob job = probe(message("https://crimsonwall.com/crimson.txt", 200, data));
        assertArrayEquals(data, job.body());
        assertNull(probe(message(URL, 200, "<html>crimson</html>".getBytes())));
    }

    @Test
    void takesDotNetByTwoBytes() {
        byte[] data = new byte[100];
        data[0] = 'M';
        data[1] = 'Z';
        assertNotNull(probe(message("https://crimsonwall.com/crimson.dll", 200, data)));
    }

    @Test
    void decodesGzipWithoutChangeOfTheMessage() {
        byte[] data = wasm("crimson-gzip".repeat(50));
        HttpMessage msg = message(URL, 200, gzip(data), "Content-Encoding: gzip");
        byte[] before = msg.getResponseBody().getBytes().clone();
        CaptureJob job = probe(msg);
        assertNotNull(job);
        assertArrayEquals(data, Intake.decode(job, 1_000_000).data());
        assertArrayEquals(before, msg.getResponseBody().getBytes());
    }

    @Test
    void stopsGzipAtTheSizeLimit() {
        byte[] data = wasm("a".repeat(100_000));
        CaptureJob job = probe(message(URL, 200, gzip(data), "Content-Encoding: gzip"));
        assertTrue(Intake.decode(job, 1_000).tooLarge());
    }

    @Test
    void takesGzipFileWithoutEncodingHeader() {
        byte[] data = wasm("crimson-unity");
        CaptureJob job = probe(message(URL + ".gz", 200, gzip(data)));
        assertArrayEquals(data, Intake.decode(job, 1_000_000).data());
    }

    @Test
    void takes304ForModuleNamesAndKnownUrls() {
        assertNotNull(probe(message(URL, 304, new byte[0])));
        assertNull(probe(message("https://crimsonwall.com/a.css", 304, new byte[0])));
        assertNotNull(
                Intake.probe(
                        message("https://crimsonwall.com/m", 304, new byte[0]),
                        1,
                        "test",
                        u -> true));
        assertEquals(304, probe(message(URL, 304, new byte[0])).status());
    }

    private static CaptureJob encoded(byte[] body, HttpEncoding... encodings) {
        return new CaptureJob(
                body, List.of(encodings), URL, "GET", 200, "", "", 1, "test", "", "", 0, 0);
    }

    @Test
    void stopsStackedEncodingsAtTheSizeLimit() {
        byte[] data = wasm("a".repeat(100_000));
        HttpEncoding gzip = HttpEncodingGzip.getSingleton();
        CaptureJob job = encoded(gzip(gzip(data)), gzip, gzip);
        assertArrayEquals(data, Intake.decode(job, 1_000_000).data());
        assertTrue(Intake.decode(job, 1_000).tooLarge());
    }

    @Test
    void doesNotDecodeAnEncodingWithoutALimit() {
        HttpEncoding unknown =
                new HttpEncoding() {
                    @Override
                    public byte[] encode(byte[] content) {
                        return content;
                    }

                    @Override
                    public byte[] decode(byte[] content) {
                        throw new AssertionError("CW: the decoder has no limit");
                    }
                };
        assertNull(Intake.decode(encoded(wasm("crimson"), unknown), 1_000).data());
    }

    @Test
    void aFullQueueKeepsLikelyModulesOnly() {
        CaptureJob other = encoded(new byte[] {1, 2, 3, 4, 5, 6, 7, 8});
        assertTrue(Intake.likelyModule(other));
        CaptureJob binary =
                new CaptureJob(
                        other.body(), List.of(), "https://crimsonwall.com/crimson.bin", "GET", 200,
                        "application/octet-stream", "", 1, "test", "", "", 0, 0);
        assertFalse(Intake.likelyModule(binary));
    }

    @Test
    void aGzipModuleWithoutAModuleNameIsLikelyAModule() {
        byte[] body = Fixtures.gzip(Fixtures.wasm("CW-" + "crimson ".repeat(20)));
        CaptureJob job =
                Intake.probe(
                        Fixtures.message(
                                "https://crimsonwall.com/crimson-data",
                                200,
                                body,
                                "Content-Type: application/octet-stream",
                                "Content-Encoding: gzip"),
                        1,
                        "test",
                        url -> false);
        assertTrue(Intake.likelyModule(job));
    }
}
