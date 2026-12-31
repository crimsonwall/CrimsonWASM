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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.IOException;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.network.HttpMessage;

/** The request must go through the sender, which in ZAP applies the network options. */
class HttpOsvTransportTest {

    private static HttpOsvTransport answering(List<HttpMessage> sent, int status) {
        return new HttpOsvTransport(
                message -> {
                    sent.add(message);
                    try {
                        message.setResponseHeader("HTTP/1.1 " + status + " X\r\n\r\n");
                    } catch (Exception e) {
                        throw new IOException(e);
                    }
                    message.setResponseBody("{\"results\":[]}");
                });
    }

    @Test
    void sendsOnePostWithTheSender() throws Exception {
        List<HttpMessage> sent = new ArrayList<>();
        String url = "https://api.osv.dev/v1/querybatch";
        assertEquals("{\"results\":[]}", answering(sent, 200).postJson(url, "{\"q\":1}"));
        assertEquals("POST", sent.get(0).getRequestHeader().getMethod());
        assertEquals(url, sent.get(0).getRequestHeader().getURI().toString());
        assertEquals("{\"q\":1}", sent.get(0).getRequestBody().toString());
    }

    @Test
    void refusesOtherHostsAndErrors() {
        List<HttpMessage> sent = new ArrayList<>();
        assertThrows(
                IOException.class,
                () -> answering(sent, 200).postJson("https://crimsonwall.com/", "{}"));
        assertEquals(0, sent.size());
        assertThrows(
                IOException.class,
                () -> answering(sent, 302).postJson("https://api.osv.dev/v1/querybatch", "{}"));
    }
}
