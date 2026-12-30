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

import com.crimsonwall.crimsonwasm.WasmCore;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.store.Exporter;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.BooleanSupplier;
import net.sf.json.JSONObject;
import org.zaproxy.zap.extension.api.API;
import org.zaproxy.zap.extension.api.ApiAction;
import org.zaproxy.zap.extension.api.ApiException;
import org.zaproxy.zap.extension.api.ApiImplementor;
import org.zaproxy.zap.extension.api.ApiOther;
import org.zaproxy.zap.extension.api.ApiResponse;
import org.zaproxy.zap.extension.api.ApiResponseElement;
import org.zaproxy.zap.extension.api.ApiResponseList;
import org.zaproxy.zap.extension.api.ApiResponseSet;
import org.zaproxy.zap.extension.api.ApiView;
import org.parosproxy.paros.network.HttpMalformedHeaderException;
import org.parosproxy.paros.network.HttpMessage;

/** The ZAP API with the prefix crimsonwasm. Secrets are masked unless the call sets reveal=true. */
public class CrimsonWasmApi extends ApiImplementor {

    private static final String PREFIX = "crimsonwasm";
    private static final int DEFAULT_COUNT = 100;
    private static final int MAX_COUNT = 10_000;

    private final WasmCore core;
    private final BooleanSupplier scanHistory;
    private final BooleanSupplier historyScanRunning;
    private final Runnable cleared;

    /** Creates an empty implementor, which ZAP uses to build the API documentation. */
    public CrimsonWasmApi() {
        this(null, () -> false, () -> false, () -> {});
    }

    public CrimsonWasmApi(
            WasmCore core,
            BooleanSupplier scanHistory,
            BooleanSupplier historyScanRunning,
            Runnable cleared) {
        this.core = core;
        this.scanHistory = scanHistory;
        this.historyScanRunning = historyScanRunning;
        this.cleared = cleared;

        String[] page = {"start", "count"};
        addApiView(new ApiView("modules", null, page));
        addApiView(new ApiView("module", new String[] {"sha256"}));
        addApiView(new ApiView("locations", null, new String[] {"sha256", "start", "count"}));
        addApiView(
                new ApiView(
                        "strings",
                        new String[] {"sha256"},
                        new String[] {"start", "count", "reveal"}));
        addApiView(
                new ApiView(
                        "findings", null, new String[] {"sha256", "start", "count", "reveal"}));
        addApiView(new ApiView("versions", null, page));
        addApiView(new ApiView("status"));
        addApiAction(new ApiAction("scanHistory"));
        addApiAction(new ApiAction("exportModule", new String[] {"sha256"}));
        addApiAction(new ApiAction("exportAll"));
        addApiAction(
                new ApiAction("setModuleFolder", new String[] {"folder"}, new String[] {"move"}));
        addApiAction(new ApiAction("clear"));
        addApiOthers(new ApiOther("download", new String[] {"sha256"}));
        addApiOthers(
                new ApiOther("decodedText", new String[] {"sha256"}, new String[] {"reveal"}));
        addApiOthers(
                new ApiOther(
                        "functionWat",
                        new String[] {"sha256", "function"},
                        new String[] {"reveal"}));
    }

    @Override
    public String getPrefix() {
        return PREFIX;
    }

    private static int number(JSONObject params, String name, int fallback) throws ApiException {
        String value = params.optString(name, "").trim();
        if (value.isEmpty()) {
            return fallback;
        }
        try {
            int n = Integer.parseInt(value);
            if (n < 0) {
                throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, name);
            }
            return n;
        } catch (NumberFormatException e) {
            throw new ApiException(ApiException.Type.BAD_FORMAT, name);
        }
    }

    private static boolean flag(JSONObject params, String name) {
        return Boolean.parseBoolean(params.optString(name, "false").trim());
    }

    private ModuleEntry module(JSONObject params) throws ApiException {
        String sha = params.optString("sha256", "").trim();
        ModuleEntry entry = core.inventory().get(sha);
        if (entry == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "sha256");
        }
        return entry;
    }

    private byte[] bytes(ModuleEntry entry) throws ApiException {
        byte[] data = core.bytes(entry.id());
        if (data == null) {
            throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "module bytes");
        }
        return data;
    }

    private static <T> List<T> page(List<T> all, JSONObject params) throws ApiException {
        int start = Math.min(number(params, "start", 0), all.size());
        int count = Math.min(number(params, "count", DEFAULT_COUNT), MAX_COUNT);
        return all.subList(start, (int) Math.min(all.size(), (long) start + count));
    }

    private static ApiResponseSet<String> set(String name, Map<String, ?> values) {
        Map<String, String> strings = new LinkedHashMap<>();
        values.forEach(
                (k, v) ->
                        strings.put(
                                k,
                                v instanceof List<?> list
                                        ? String.join(
                                                "\n", list.stream().map(String::valueOf).toList())
                                        : String.valueOf(v)));
        return new ApiResponseSet<>(name, strings);
    }

    private static ApiResponseList list(
            String name, String item, List<? extends Map<String, ?>> rows) {
        ApiResponseList result = new ApiResponseList(name);
        rows.forEach(row -> result.addItem(set(item, row)));
        return result;
    }

    private static Map<String, Object> locationMap(String sha, Location l) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("sha256", sha);
        m.put("url", l.url());
        m.put("method", l.method());
        m.put("status", l.status());
        m.put("contentType", l.contentType());
        m.put("referer", l.referer());
        m.put("historyId", l.historyId());
        m.put("source", l.source());
        m.put("firstSeen", l.firstTime());
        m.put("lastSeen", l.lastTime());
        m.put("hits", l.hits());
        return m;
    }

    @Override
    public ApiResponse handleApiView(String name, JSONObject params) throws ApiException {
        switch (name) {
            case "modules":
                return list(name, "module", page(core.listModules(), params));
            case "module":
                return set(name, core.getModule(module(params).id()));
            case "locations":
                {
                    List<ModuleEntry> entries =
                            params.optString("sha256", "").isBlank()
                                    ? core.inventory().modules()
                                    : List.of(module(params));
                    List<Map<String, Object>> rows = new ArrayList<>();
                    entries.forEach(
                            e ->
                                    e.locations()
                                            .forEach(l -> rows.add(locationMap(e.id(), l))));
                    return list(name, "location", page(rows, params));
                }
            case "strings":
                {
                    ModuleEntry entry = module(params);
                    int count = Math.min(number(params, "count", DEFAULT_COUNT), MAX_COUNT);
                    return list(
                            name,
                            "string",
                            core.getStrings(
                                    entry.id(),
                                    number(params, "start", 0),
                                    count,
                                    flag(params, "reveal")));
                }
            case "findings":
                {
                    List<ModuleEntry> entries =
                            params.optString("sha256", "").isBlank()
                                    ? core.inventory().modules()
                                    : List.of(module(params));
                    List<Map<String, Object>> rows = new ArrayList<>();
                    for (ModuleEntry e : entries) {
                        for (Map<String, Object> row :
                                core.getFindings(e.id(), flag(params, "reveal"))) {
                            row.put("sha256", e.id());
                            rows.add(row);
                        }
                    }
                    return list(name, "finding", page(rows, params));
                }
            case "versions":
                {
                    List<Map<String, Object>> rows = new ArrayList<>();
                    for (ModuleEntry e : core.inventory().modules()) {
                        for (VersionInfo v : e.versions()) {
                            Map<String, Object> m = new LinkedHashMap<>();
                            m.put("sha256", e.id());
                            m.put("component", v.component());
                            m.put("version", v.version());
                            m.put("source", v.source());
                            m.put("confidence", v.confidence());
                            m.put("offset", v.offset());
                            rows.add(m);
                        }
                    }
                    return list(name, "version", page(rows, params));
                }
            case "status":
                {
                    Map<String, Object> m = new LinkedHashMap<>();
                    m.put("queue", core.worker().pending());
                    m.put("modules", core.inventory().size());
                    m.put("locations", core.inventory().locationCount());
                    m.put("historyScanRunning", historyScanRunning.getAsBoolean());
                    m.put("moduleFolder", core.fileStore().folder());
                    String problem = core.fileStore().problem();
                    m.put("fileStorage", problem == null ? "ok" : problem);
                    return set(name, m);
                }
            default:
                throw new ApiException(ApiException.Type.BAD_VIEW, name);
        }
    }

    private Path exportFolder() throws IOException {
        Path dir = core.settings().home().resolve("export");
        Files.createDirectories(dir);
        return dir;
    }

    private Path export(ModuleEntry entry) throws ApiException, IOException {
        byte[] data = bytes(entry);
        Path file = exportFolder().resolve(Exporter.fileName(entry));
        Files.write(file, data);
        Files.writeString(
                Path.of(file + ".json"),
                Exporter.json(entry, core.masker(entry.id(), data), data, false),
                StandardCharsets.UTF_8);
        return file;
    }

    @Override
    public ApiResponse handleApiAction(String name, JSONObject params) throws ApiException {
        try {
            switch (name) {
                case "scanHistory":
                    return scanHistory.getAsBoolean()
                            ? ApiResponseElement.OK
                            : ApiResponseElement.FAIL;
                case "exportModule":
                    return new ApiResponseElement("file", export(module(params)).toString());
                case "exportAll":
                    {
                        int count = 0;
                        for (ModuleEntry entry : core.inventory().modules()) {
                            if (!entry.isPlaceholder() && core.bytes(entry.id()) != null) {
                                export(entry);
                                count++;
                            }
                        }
                        return new ApiResponseElement("exported", String.valueOf(count));
                    }
                case "setModuleFolder":
                    {
                        int moved =
                                core.setModuleFolder(
                                        Path.of(params.getString("folder")), flag(params, "move"));
                        return new ApiResponseElement("moved", String.valueOf(moved));
                    }
                case "clear":
                    core.clear();
                    cleared.run();
                    return ApiResponseElement.OK;
                default:
                    throw new ApiException(ApiException.Type.BAD_ACTION, name);
            }
        } catch (InvalidPathException e) {
            throw new ApiException(ApiException.Type.ILLEGAL_PARAMETER, "folder");
        } catch (IOException e) {
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage());
        }
    }

    @Override
    public HttpMessage handleApiOther(HttpMessage msg, String name, JSONObject params)
            throws ApiException {
        byte[] body;
        String type = "text/plain; charset=utf-8";
        String disposition = null;
        switch (name) {
            case "download":
                {
                    ModuleEntry entry = module(params);
                    body = bytes(entry);
                    type = "application/octet-stream";
                    disposition = "attachment; filename=\"" + Exporter.fileName(entry) + "\"";
                    break;
                }
            case "decodedText":
                {
                    String text = core.decodedText(module(params).id(), flag(params, "reveal"));
                    if (text == null) {
                        throw new ApiException(ApiException.Type.DOES_NOT_EXIST, "module bytes");
                    }
                    body = text.getBytes(StandardCharsets.UTF_8);
                    break;
                }
            case "functionWat":
                {
                    ModuleEntry entry = module(params);
                    byte[] data = bytes(entry);
                    String wat =
                            core.engine().functionWat(data, number(params, "function", 0));
                    if (!flag(params, "reveal")) {
                        wat = core.masker(entry.id(), data).mask(wat);
                    }
                    body = wat.getBytes(StandardCharsets.UTF_8);
                    break;
                }
            default:
                throw new ApiException(ApiException.Type.BAD_OTHER, name);
        }
        try {
            msg.setResponseHeader(API.getDefaultResponseHeader(type, body.length, false));
            if (disposition != null) {
                msg.getResponseHeader().setHeader("Content-Disposition", disposition);
            }
        } catch (HttpMalformedHeaderException e) {
            throw new ApiException(ApiException.Type.INTERNAL_ERROR, e.getMessage());
        }
        msg.setResponseBody(body);
        return msg;
    }
}
