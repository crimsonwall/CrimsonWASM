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
package com.crimsonwall.crimsonwasm.ui;

import com.crimsonwall.crimsonwasm.ExtensionCrimsonWasm;
import com.crimsonwall.crimsonwasm.Msg;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.view.messagecontainer.http.HttpMessageContainer;
import org.zaproxy.zap.view.popup.PopupMenuItemHttpMessageContainer;

/** The context menu item "Open in CrimsonWasm" for History, Sites and Search. */
@SuppressWarnings("serial")
public class PopupMenuOpenInWasm extends PopupMenuItemHttpMessageContainer {

    private final transient ExtensionCrimsonWasm extension;

    public PopupMenuOpenInWasm(ExtensionCrimsonWasm extension) {
        super(Msg.get("popup.open"));
        setIcon(ExtensionCrimsonWasm.getIcon());
        this.extension = extension;
    }

    @Override
    protected boolean isEnableForInvoker(Invoker invoker, HttpMessageContainer container) {
        return invoker == Invoker.HISTORY_PANEL
                || invoker == Invoker.SITES_PANEL
                || invoker == Invoker.SEARCH_PANEL;
    }

    @Override
    public void performAction(HttpMessage message) {
        extension.openMessage(message);
    }

    @Override
    public boolean isSafe() {
        return true;
    }
}
