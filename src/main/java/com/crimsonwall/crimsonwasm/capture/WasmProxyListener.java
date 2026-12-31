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
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.core.proxy.ProxyListener;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.network.HttpMessage;

/**
 * The main capture path. It runs after the history listener, so the history reference exists when
 * ZAP saved the record. It never changes a message.
 */
public final class WasmProxyListener implements ProxyListener {

    private static final Logger LOGGER = LogManager.getLogger(WasmProxyListener.class);

    /** Higher than the order of the ZAP history listener, which is 5000. */
    private static final int ORDER = 5100;

    private final WasmCore core;

    public WasmProxyListener(WasmCore core) {
        this.core = core;
    }

    @Override
    public int getArrangeableListenerOrder() {
        return ORDER;
    }

    @Override
    public boolean onHttpRequestSend(HttpMessage msg) {
        return true;
    }

    @Override
    public boolean onHttpResponseReceive(HttpMessage msg) {
        try {
            HistoryReference ref = msg.getHistoryRef();
            core.offer(
                    Intake.probe(
                            msg, ref == null ? 0 : ref.getHistoryId(), "proxy", core::knowsUrl));
        } catch (RuntimeException e) {
            LOGGER.warn("Crimson Wasm cannot check a response", e);
        }
        return true;
    }
}
