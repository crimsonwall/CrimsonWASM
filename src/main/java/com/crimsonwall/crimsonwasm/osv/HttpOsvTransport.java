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
package com.crimsonwall.crimsonwasm.osv;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import org.apache.commons.httpclient.URI;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpRequestHeader;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.network.HttpRequestConfig;

/**
 * The default transport. It sends with the ZAP HTTP sender, so the ZAP proxy and SOCKS options
 * apply. It does not follow redirects. It only talks to api.osv.dev.
 */
public final class HttpOsvTransport implements OsvTransport {

    /** The largest response that the transport accepts. */
    private static final int MAX_RESPONSE = 16 * 1024 * 1024;

    /** Sends one message and puts the response into it. Tests supply their own. */
    interface Sender {
        void send(HttpMessage message) throws IOException;
    }

    private final Sender sender;

    /**
     * Creates the transport.
     *
     * @param timeoutMillis the time limit for one request
     */
    public HttpOsvTransport(int timeoutMillis) {
        this(zapSender(Math.max(1000, timeoutMillis)));
    }

    HttpOsvTransport(Sender sender) {
        this.sender = sender;
    }

    /** Makes the ZAP sender at the first request, when ZAP is ready. */
    private static Sender zapSender(int timeoutMillis) {
        return new Sender() {
            private HttpSender http;

            @Override
            public synchronized void send(HttpMessage message) throws IOException {
                if (http == null) {
                    http = new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR);
                    // Do not add the cookies or the state of the target to this request.
                    http.setUseGlobalState(false);
                    http.setUseCookies(false);
                }
                http.sendAndReceive(
                        message,
                        HttpRequestConfig.builder()
                                .setFollowRedirects(false)
                                .setNotifyListeners(false)
                                .setSoTimeout(timeoutMillis)
                                .build());
            }
        };
    }

    @Override
    public String postJson(String url, String body) throws IOException {
        if (!url.startsWith("https://api.osv.dev/")) {
            throw new IOException("only api.osv.dev is allowed");
        }
        HttpMessage message = new HttpMessage(new URI(url, true));
        HttpRequestHeader header = message.getRequestHeader();
        header.setMethod(HttpRequestHeader.POST);
        header.setHeader("Content-Type", "application/json");
        header.setHeader("Accept", "application/json");
        message.getRequestBody().setBody(body.getBytes(StandardCharsets.UTF_8));
        header.setContentLength(message.getRequestBody().length());
        try {
            sender.send(message);
        } catch (RuntimeException e) {
            throw new IOException("cannot send the request: " + e.getMessage(), e);
        }
        int status = message.getResponseHeader().getStatusCode();
        if (status / 100 != 2) {
            throw new IOException("OSV returned HTTP " + status);
        }
        if (message.getResponseBody().length() > MAX_RESPONSE) {
            throw new IOException("the OSV response is too large");
        }
        return new String(message.getResponseBody().getContent(), StandardCharsets.UTF_8);
    }
}
