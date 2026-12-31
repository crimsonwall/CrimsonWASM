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
import java.util.function.IntSupplier;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.network.HttpMessage;
import org.parosproxy.paros.network.HttpSender;
import org.zaproxy.zap.network.HttpSenderListener;

/**
 * Captures bodies from ZAP components that are larger than the history limit. The history and the
 * passive rule cannot see these bodies. The proxy listener handles proxy traffic.
 */
public final class WasmSenderListener implements HttpSenderListener {

    private static final Logger LOGGER = LogManager.getLogger(WasmSenderListener.class);

    private final WasmCore core;
    private final IntSupplier historyLimit;

    public WasmSenderListener(WasmCore core, IntSupplier historyLimit) {
        this.core = core;
        this.historyLimit = historyLimit;
    }

    @Override
    public int getListenerOrder() {
        return 5100;
    }

    @Override
    public void onHttpRequestSend(HttpMessage msg, int initiator, HttpSender sender) {
        // Responses only.
    }

    @Override
    public void onHttpResponseReceive(HttpMessage msg, int initiator, HttpSender sender) {
        try {
            if (initiator != HttpSender.PROXY_INITIATOR
                    && msg.getResponseBody().length() > historyLimit.getAsInt()) {
                core.offer(Intake.probe(msg, 0, "zap sender", core::knowsUrl));
            }
        } catch (RuntimeException e) {
            LOGGER.warn("Crimson Wasm cannot check a response", e);
        }
    }
}
