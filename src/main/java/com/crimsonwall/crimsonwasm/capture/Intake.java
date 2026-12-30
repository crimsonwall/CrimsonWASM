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

import com.crimsonwall.crimsonwasm.engine.WasmEngine;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.function.Predicate;
import java.util.zip.GZIPInputStream;
import java.util.zip.Inflater;
import java.util.zip.InflaterInputStream;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.network.HttpEncoding;
import org.zaproxy.zap.network.HttpEncodingDeflate;
import org.zaproxy.zap.network.HttpEncodingGzip;
import org.zaproxy.zap.network.HttpResponseBody;

/**
 * The quick check of a message. It reads the first bytes only. It never parses and never changes the
 * message. It is safe on a proxy thread.
 */
public final class Intake {

    private static final int PEEK = 80;

    private Intake() {}

    /**
     * Makes a job for a message that can hold a module.
     *
     * @param msg the message
     * @param historyId the history id, or 0
     * @param source the name of the capture path
     * @param knownUrl tells whether the inventory knows a URL, for 304 responses
     * @return the job, or null for all other traffic
     */
    public static CaptureJob probe(
            HttpMessage msg, int historyId, String source, Predicate<String> knownUrl) {
        if (msg == null || msg.getRequestHeader().getURI() == null) {
            return null;
        }
        int status = msg.getResponseHeader().getStatusCode();
        String url = msg.getRequestHeader().getURI().toString();
        if (status == 304) {
            return hasModuleName(url) || knownUrl.test(url)
                    ? job(msg, url, null, List.of(), historyId, source)
                    : null;
        }
        HttpResponseBody body = msg.getResponseBody();
        byte[] raw = body.getBytes();
        if (raw == null || raw.length < 8) {
            return null;
        }
        List<HttpEncoding> encodings = new ArrayList<>(body.getContentEncodings());
        String header = msg.getResponseHeader().getHeader("Content-Encoding");
        String declared = header == null ? "" : header.trim().toLowerCase(Locale.ROOT);
        if (encodings.isEmpty()) {
            if (isWasmOrMz(raw)) {
                return job(msg, url, raw.clone(), encodings, historyId, source);
            }
            if (isGzip(raw) && (declared.contains("gzip") || isGzipName(url))) {
                encodings.add(HttpEncodingGzip.getSingleton());
            } else if (!declared.isEmpty()
                    && !declared.equals("identity")
                    && hasHint(url, msg.getResponseHeader().getHeader("Content-Type"))) {
                return job(msg, url, raw.clone(), encodings, historyId, source);
            } else {
                return null;
            }
        }
        HttpEncoding first = encodings.get(0);
        boolean candidate;
        if (encodings.size() == 1
                && (first instanceof HttpEncodingGzip || first instanceof HttpEncodingDeflate)) {
            byte[] head = peek(raw, first instanceof HttpEncodingGzip);
            candidate = head != null && isWasmOrMz(head);
        } else {
            candidate = hasHint(url, msg.getResponseHeader().getHeader("Content-Type"));
        }
        return candidate ? job(msg, url, raw.clone(), encodings, historyId, source) : null;
    }

    private static boolean isWasmOrMz(byte[] data) {
        return WasmEngine.looksLikeWasm(data) || WasmEngine.looksLikeDotNet(data);
    }

    private static boolean isGzip(byte[] data) {
        return data.length > 2 && data[0] == 0x1f && data[1] == (byte) 0x8b;
    }

    private static String path(String url) {
        return url.split("[?#]", 2)[0].toLowerCase(Locale.ROOT);
    }

    private static boolean isGzipName(String url) {
        String p = path(url);
        return p.endsWith(".wasm.gz") || p.endsWith(".dll.gz");
    }

    static boolean hasModuleName(String url) {
        String p = path(url);
        return p.endsWith(".wasm") || p.endsWith(".dll") || isGzipName(url);
    }

    private static boolean hasHint(String url, String contentType) {
        String type = contentType == null ? "" : contentType.toLowerCase(Locale.ROOT);
        return hasModuleName(url)
                || type.contains("wasm")
                || type.startsWith("application/octet-stream");
    }

    private static InputStream stream(byte[] raw, boolean gzip, boolean noWrap) throws IOException {
        InputStream in = new ByteArrayInputStream(raw);
        return gzip ? new GZIPInputStream(in) : new InflaterInputStream(in, new Inflater(noWrap));
    }

    private static byte[] peek(byte[] raw, boolean gzip) {
        for (boolean noWrap : new boolean[] {false, true}) {
            try (InputStream in = stream(raw, gzip, noWrap)) {
                return in.readNBytes(PEEK);
            } catch (IOException e) {
                if (gzip) {
                    break;
                }
            }
        }
        return null;
    }

    /** The result of {@link #decode}. Data is null when the body is damaged or too large. */
    public record Decoded(byte[] data, boolean tooLarge) {}

    /**
     * Removes the content encoding on the worker thread. It stops at the size limit, so a
     * compression bomb cannot use all memory.
     */
    public static Decoded decode(CaptureJob job, long limit) {
        byte[] raw = job.body();
        List<HttpEncoding> encodings = job.encodings();
        if (encodings.isEmpty()) {
            return new Decoded(raw, raw.length > limit);
        }
        HttpEncoding first = encodings.get(0);
        boolean gzip = first instanceof HttpEncodingGzip;
        if (encodings.size() == 1 && (gzip || first instanceof HttpEncodingDeflate)) {
            for (boolean noWrap : new boolean[] {false, true}) {
                try (InputStream in = stream(raw, gzip, noWrap)) {
                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                    byte[] buffer = new byte[64 * 1024];
                    int n;
                    while ((n = in.read(buffer)) >= 0) {
                        out.write(buffer, 0, n);
                        if (out.size() > limit) {
                            return new Decoded(Arrays.copyOf(out.toByteArray(), PEEK), true);
                        }
                    }
                    return new Decoded(out.toByteArray(), false);
                } catch (IOException e) {
                    if (gzip) {
                        break;
                    }
                }
            }
            return new Decoded(null, false);
        }
        HttpResponseBody body = new HttpResponseBody();
        body.setBody(raw);
        body.setContentEncodings(encodings);
        byte[] data = body.getContent();
        if (body.hasContentEncodingErrors()) {
            return new Decoded(null, false);
        }
        return new Decoded(data, data.length > limit);
    }

    private static CaptureJob job(
            HttpMessage msg,
            String url,
            byte[] body,
            List<HttpEncoding> encodings,
            int historyId,
            String source) {
        String referer = msg.getRequestHeader().getHeader("Referer");
        String type = msg.getResponseHeader().getHeader("Content-Type");
        return new CaptureJob(
                body,
                List.copyOf(encodings),
                url,
                msg.getRequestHeader().getMethod(),
                msg.getResponseHeader().getStatusCode(),
                type == null ? "" : type,
                referer == null ? "" : referer,
                Math.max(historyId, 0),
                source,
                msg.getRequestHeader().toString(),
                msg.getResponseHeader().toString(),
                System.currentTimeMillis(),
                0);
    }

    /** Returns the job with the given session generation. */
    public static CaptureJob stamp(CaptureJob j, long generation) {
        return new CaptureJob(
                j.body(), j.encodings(), j.url(), j.method(), j.status(), j.contentType(),
                j.referer(), j.historyId(), j.source(), j.requestHeader(), j.responseHeader(),
                j.time(), generation);
    }
}
