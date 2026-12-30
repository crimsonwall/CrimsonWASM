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

import com.crimsonwall.crimsonwasm.WasmCore;
import java.io.IOException;
import org.apache.commons.httpclient.URI;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;

/**
 * Sends a new request without cache headers, after a user action only. It obeys the ZAP mode. Do
 * not call it on the Swing thread.
 */
public final class Refetcher {

    private Refetcher() {}

    /** Returns true when the ZAP mode allows a request to this URL. */
    public static boolean allowed(String url) {
        Control.Mode mode = Control.getSingleton().getMode();
        if (mode == Control.Mode.safe) {
            return false;
        }
        return mode != Control.Mode.protect || Model.getSingleton().getSession().isInScope(url);
    }

    /**
     * Gets the URL again.
     *
     * @param core the core
     * @param original the request to copy, can be null
     * @param url the URL
     * @throws IOException when the request fails
     */
    public static void refetch(WasmCore core, HttpMessage original, String url) throws IOException {
        if (!allowed(url)) {
            throw new IOException("The ZAP mode does not allow this request");
        }
        HttpMessage msg =
                original == null
                        ? new HttpMessage(new URI(url, true))
                        : original.cloneRequest();
        for (String header :
                new String[] {"If-Modified-Since", "If-None-Match", "If-Range", "Range"}) {
            msg.getRequestHeader().setHeader(header, null);
        }
        msg.getRequestHeader().setHeader("Cache-Control", "no-cache");
        msg.getRequestHeader().setHeader("Pragma", "no-cache");
        new HttpSender(HttpSender.MANUAL_REQUEST_INITIATOR).sendAndReceive(msg);
        int historyId = 0;
        try {
            historyId =
                    new HistoryReference(
                                    Model.getSingleton().getSession(),
                                    HistoryReference.TYPE_ZAP_USER,
                                    msg)
                            .getHistoryId();
        } catch (Exception e) {
            // ZAP cannot save a large body. The capture continues without a history record.
        }
        core.offer(Intake.probe(msg, historyId, "refetch", core::knowsUrl));
    }
}
