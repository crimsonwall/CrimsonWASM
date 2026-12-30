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
package com.crimsonwall.crimsonwasm.scan;

import com.crimsonwall.crimsonwasm.ExtensionCrimsonWasm;
import com.crimsonwall.crimsonwasm.Msg;
import com.crimsonwall.crimsonwasm.alert.AlertFactory;
import com.crimsonwall.crimsonwasm.alert.AlertType;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.util.EnumSet;
import java.util.List;
import net.htmlparser.jericho.Source;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.pscan.PluginPassiveScanner;

/**
 * The passive scan rule. It only gives the response to the worker. The worker raises the alerts. The
 * rule entry in ZAP holds the threshold, and the value OFF stops all CrimsonWasm alerts.
 */
public class WasmPassiveScanRule extends PluginPassiveScanner {

    /** The plugin id reserved for CrimsonWasm. */
    public static final int PLUGIN_ID = 60700;

    @Override
    public int getPluginId() {
        return PLUGIN_ID;
    }

    @Override
    public String getName() {
        return Msg.get("pscan.name");
    }

    @Override
    public void scanHttpRequestSend(HttpMessage msg, int id) {
        // Response side only.
    }

    @Override
    public void scanHttpResponseReceive(HttpMessage msg, int id, Source source) {
        ExtensionCrimsonWasm extension =
                Control.getSingleton()
                        .getExtensionLoader()
                        .getExtension(ExtensionCrimsonWasm.class);
        if (extension != null) {
            extension.passiveIntake(msg, id);
        }
    }

    @Override
    public List<Alert> getExampleAlerts() {
        ModuleEntry example = new ModuleEntry("0".repeat(64));
        example.setName("crimson-example.wasm");
        return AlertFactory.build(example, EnumSet.of(AlertType.MODULE));
    }
}
