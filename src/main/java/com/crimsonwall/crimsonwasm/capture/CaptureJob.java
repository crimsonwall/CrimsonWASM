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

import java.util.List;
import org.zaproxy.zap.network.HttpEncoding;

/**
 * One item for the worker. It is a snapshot, so the worker never touches the live message. The body
 * is null for a 304 response and for a job that the queue did not accept.
 */
public record CaptureJob(
        byte[] body,
        List<HttpEncoding> encodings,
        String url,
        String method,
        int status,
        String contentType,
        String referer,
        int historyId,
        String source,
        String requestHeader,
        String responseHeader,
        long time,
        long generation) {

    /** Returns a copy without the body. */
    public CaptureJob withoutBody() {
        return new CaptureJob(
                null, List.of(), url, method, status, contentType, referer, historyId, source,
                requestHeader, responseHeader, time, generation);
    }

    /** Returns the memory that the body uses. */
    public long bytes() {
        return body == null ? 0 : body.length;
    }
}
