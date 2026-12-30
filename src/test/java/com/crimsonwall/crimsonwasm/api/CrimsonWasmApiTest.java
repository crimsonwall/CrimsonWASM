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
package com.crimsonwall.crimsonwasm.api;

import static com.crimsonwall.crimsonwasm.Fixtures.wasm;
import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.WasmCore;
import com.crimsonwall.crimsonwasm.capture.CaptureJob;
import com.crimsonwall.crimsonwasm.capture.Effects;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.store.Inventory;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.nio.file.Path;
import net.sf.json.JSONObject;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.api.ApiException;

class CrimsonWasmApiTest {

    @TempDir Path home;

    @Test
    void servesViewsAndDownloads() throws Exception {
        WasmCore core =
                new WasmCore(
                        home,
                        new Effects() {
                            @Override
                            public void located(
                                    ModuleEntry e, Location l, CaptureJob j, Inventory.Added a) {}

                            @Override
                            public void analysed(
                                    ModuleEntry e, AnalysisResult r, byte[] d, CaptureJob j) {}
                        },
                        id -> null);
        try {
            byte[] data = wasm("crimson-api");
            String sha = core.submit(data, "https://crimsonwall.com/crimson.wasm");
            assertTrue(core.worker().awaitIdle(10_000));
            CrimsonWasmApi api = new CrimsonWasmApi(core, () -> true, () -> false, () -> {});
            JSONObject params = new JSONObject();
            params.put("sha256", sha);
            for (String view :
                    new String[] {
                        "modules", "module", "locations", "strings", "findings", "versions",
                        "status"
                    }) {
                api.handleApiView(view, params).toJSON();
            }
            assertTrue(api.handleApiView("modules", params).toJSON().toString().contains(sha));
            assertArrayEquals(
                    data,
                    api.handleApiOther(new HttpMessage(), "download", params)
                            .getResponseBody()
                            .getBytes());
            api.handleApiAction("exportAll", params);
            params.put("sha256", "../crimson");
            assertThrows(ApiException.class, () -> api.handleApiView("module", params));
            params.put("start", "-1");
            assertThrows(ApiException.class, () -> api.handleApiView("modules", params));
        } finally {
            core.shutdown();
        }
    }
}
