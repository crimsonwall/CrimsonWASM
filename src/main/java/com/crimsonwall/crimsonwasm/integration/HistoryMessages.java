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
package com.crimsonwall.crimsonwasm.integration;

import java.nio.charset.StandardCharsets;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;

/** Reads history records, and builds messages for records that ZAP does not have. */
public final class HistoryMessages {

    private static final Logger LOGGER = LogManager.getLogger(HistoryMessages.class);

    private HistoryMessages() {}

    /** Returns the history reference of an id, or null. */
    public static HistoryReference reference(int historyId) {
        if (historyId <= 0) {
            return null;
        }
        try {
            return new HistoryReference(historyId);
        } catch (Exception e) {
            LOGGER.debug("Cannot read history record {}", historyId, e);
            return null;
        }
    }

    /** Returns the decoded response body of a history record, or null. */
    public static byte[] body(int historyId) {
        HistoryReference ref = reference(historyId);
        if (ref == null) {
            return null;
        }
        try {
            return ref.getHttpMessage().getResponseBody().getContent();
        } catch (Exception e) {
            LOGGER.debug("Cannot read the body of history record {}", historyId, e);
            return null;
        }
    }

    /** Returns true when a message can use this URL. */
    public static boolean isWebUrl(String url) {
        return url != null && (url.startsWith("http://") || url.startsWith("https://"));
    }

    /**
     * Builds a message with the original headers and a new text body. It is used for large modules
     * that the history cannot hold, and for derived records.
     *
     * @param url the module URL, used when there are no headers
     * @param requestHeader the original request header, can be empty
     * @param responseHeader the original response header, can be empty
     * @param text the new body
     * @return the message
     */
    public static HttpMessage textMessage(
            String url, String requestHeader, String responseHeader, String text)
            throws HttpMalformedHeaderException {
        HttpMessage msg = new HttpMessage();
        msg.setRequestHeader(
                requestHeader == null || requestHeader.isBlank()
                        ? "GET " + url + " HTTP/1.1\r\n\r\n"
                        : requestHeader);
        msg.setResponseHeader(
                responseHeader == null || responseHeader.isBlank()
                        ? "HTTP/1.1 200 OK\r\n\r\n"
                        : responseHeader);
        byte[] body = text.getBytes(StandardCharsets.UTF_8);
        msg.getResponseHeader().setHeader("Content-Encoding", null);
        msg.getResponseHeader().setHeader("Transfer-Encoding", null);
        msg.getResponseHeader().setHeader("Content-Type", "text/plain; charset=utf-8");
        msg.getResponseHeader().setHeader("Content-Length", String.valueOf(body.length));
        msg.setResponseBody(body);
        return msg;
    }
}
