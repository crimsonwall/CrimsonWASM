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
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;

/**
 * The default transport. It uses the JDK HTTP client over HTTPS. It does not follow redirects and
 * it does not use ZAP upstream proxy settings. It only talks to api.osv.dev.
 */
public final class HttpOsvTransport implements OsvTransport {

    private final HttpClient client;
    private final Duration requestTimeout;

    /**
     * Creates the transport.
     *
     * @param timeoutMillis the time limit for one request
     */
    public HttpOsvTransport(long timeoutMillis) {
        this.requestTimeout = Duration.ofMillis(Math.max(1000, timeoutMillis));
        this.client =
                HttpClient.newBuilder()
                        .connectTimeout(requestTimeout)
                        .followRedirects(HttpClient.Redirect.NEVER)
                        .build();
    }

    @Override
    public String postJson(String url, String body) throws IOException {
        if (!url.startsWith("https://api.osv.dev/")) {
            throw new IOException("only api.osv.dev is allowed");
        }
        HttpRequest request =
                HttpRequest.newBuilder(URI.create(url))
                        .timeout(requestTimeout)
                        .header("Content-Type", "application/json")
                        .header("Accept", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofString(body))
                        .build();
        try {
            HttpResponse<String> response =
                    client.send(request, HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() / 100 != 2) {
                throw new IOException("OSV returned HTTP " + response.statusCode());
            }
            return response.body();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IOException("interrupted");
        }
    }
}
