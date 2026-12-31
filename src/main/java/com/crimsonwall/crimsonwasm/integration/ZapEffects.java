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
package com.crimsonwall.crimsonwasm.integration;

import com.crimsonwall.crimsonwasm.WasmCore;
import com.crimsonwall.crimsonwasm.alert.AlertFactory;
import com.crimsonwall.crimsonwasm.capture.CaptureJob;
import com.crimsonwall.crimsonwasm.capture.Effects;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.scan.WasmPassiveScanRule;
import com.crimsonwall.crimsonwasm.store.Inventory;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import com.crimsonwall.crimsonwasm.store.ModuleState;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.parosproxy.paros.control.Control;
import org.parosproxy.paros.core.scanner.Alert;
import org.parosproxy.paros.extension.history.ExtensionHistory;
import org.parosproxy.paros.model.HistoryReference;
import org.parosproxy.paros.model.Model;
import org.parosproxy.paros.network.HttpMessage;
import org.zaproxy.zap.extension.alert.ExtensionAlert;

/** The ZAP side of a capture: history tags, events, alerts and derived records. */
public class ZapEffects implements Effects {

    public static final String TAG_WASM = "wasm";
    public static final String TAG_DOTNET = "wasm-dotnet";
    public static final String TAG_SECRET = "wasm-secret";
    public static final String TAG_DERIVED = "wasm-decoded";

    private static final Logger LOGGER = LogManager.getLogger(ZapEffects.class);

    private final Supplier<WasmCore> core;
    private final CrimsonWasmEventPublisher events;

    public ZapEffects(Supplier<WasmCore> core, CrimsonWasmEventPublisher events) {
        this.core = core;
        this.events = events;
    }

    /** Runs one effect only while the session of the job is open. */
    private void step(CaptureJob job, Runnable effect) {
        WasmCore c = core.get();
        // The core is null after the unload.
        if (c != null) {
            c.ifCurrent(job.generation(), effect);
        }
    }

    @Override
    public void located(
            ModuleEntry entry, Location location, CaptureJob job, Inventory.Added added) {
        if (added != Inventory.Added.SEEN_AGAIN) {
            step(job, () -> tag(entry, location.historyId()));
        }
        step(
                job,
                () ->
                        events.module(
                                added == Inventory.Added.NEW_MODULE
                                        ? CrimsonWasmEventPublisher.MODULE_ADDED
                                        : CrimsonWasmEventPublisher.MODULE_SEEN,
                                entry,
                                location));
        // A new analysed module gets its alerts in analysed().
        boolean newLarge =
                added == Inventory.Added.NEW_MODULE && entry.state() == ModuleState.TOO_LARGE;
        boolean newUrl =
                added == Inventory.Added.NEW_LOCATION
                        && (entry.state() == ModuleState.ANALYSED
                                || entry.state() == ModuleState.TOO_LARGE)
                        && entry.locations().stream()
                                        .filter(l -> l.url().equals(location.url()))
                                        .count()
                                == 1;
        if (newLarge || newUrl) {
            raise(entry, location, job);
        }
    }

    @Override
    public void analysed(ModuleEntry entry, AnalysisResult result, byte[] data, CaptureJob job) {
        Location current =
                entry.locations().stream()
                        .filter(l -> l.url().equals(job.url()))
                        .reduce((a, b) -> b)
                        .orElse(null);
        step(
                job,
                () -> {
                    events.module(CrimsonWasmEventPublisher.MODULE_ANALYZED, entry, current);
                    for (Finding finding : entry.findings()) {
                        events.finding(entry, current, finding);
                    }
                });
        Map<String, Location> urls = new LinkedHashMap<>();
        for (Location location : entry.locations()) {
            urls.putIfAbsent(location.url(), location);
            step(job, () -> tag(entry, location.historyId()));
        }
        urls.values().forEach(location -> raise(entry, location, job));
        step(job, () -> derivedRecord(entry, result, job));
    }

    private static void tag(ModuleEntry entry, int historyId) {
        // An oversize module has no hash, but it is a module. Other placeholders are not.
        if (entry.isPlaceholder() && entry.state() != ModuleState.TOO_LARGE) {
            return;
        }
        HistoryReference ref = HistoryMessages.reference(historyId);
        if (ref == null) {
            return;
        }
        boolean dotNet =
                entry.kind() == ModuleKind.DOTNET_PE || entry.kind() == ModuleKind.DOTNET_WEBCIL;
        addTag(ref, dotNet ? TAG_DOTNET : TAG_WASM);
        if (entry.findings().stream().anyMatch(f -> f.category() == FindingCategory.SECRET)) {
            addTag(ref, TAG_SECRET);
        }
    }

    private static void addTag(HistoryReference ref, String tag) {
        if (!ref.getTags().contains(tag)) {
            ref.addTag(tag);
        }
    }

    /** Returns false when the user set the threshold of the rule to OFF. */
    private static boolean ruleEnabled() {
        try {
            WasmPassiveScanRule rule = new WasmPassiveScanRule();
            rule.setConfig(Model.getSingleton().getOptionsParam().getConfig());
            rule.loadFrom(Model.getSingleton().getOptionsParam().getConfig());
            return !"OFF".equals(String.valueOf(rule.getAlertThreshold()));
        } catch (RuntimeException e) {
            LOGGER.debug("Cannot read the rule threshold", e);
            return true;
        }
    }

    private void raise(ModuleEntry entry, Location location, CaptureJob job) {
        ExtensionAlert extension =
                Control.getSingleton().getExtensionLoader().getExtension(ExtensionAlert.class);
        WasmCore c = core.get();
        if (c == null || extension == null || !ruleEnabled()) {
            return;
        }
        List<Alert> alerts = AlertFactory.build(entry, c.settings().enabledAlerts());
        for (Alert alert : alerts) {
            step(job, () -> raiseOne(extension, alert, entry, location, job));
        }
    }

    /** Raises one alert at one location. */
    private void raiseOne(
            ExtensionAlert extension,
            Alert alert,
            ModuleEntry entry,
            Location location,
            CaptureJob job) {
        try {
            HistoryReference ref = HistoryMessages.reference(location.historyId());
            HttpMessage msg;
            if (ref != null) {
                msg = ref.getHttpMessage();
            } else if (HistoryMessages.isWebUrl(location.url())) {
                msg = substitute(entry, location, job);
            } else {
                return;
            }
            alert.setMessage(msg);
            alert.setUri(location.url());
            extension.alertFound(alert, ref);
        } catch (Exception e) {
            LOGGER.warn("Cannot raise alert {} for {}", alert.getAlertRef(), location.url(), e);
        }
    }

    private static HttpMessage substitute(ModuleEntry entry, Location location, CaptureJob job)
            throws Exception {
        boolean same = job.url().equals(location.url());
        return HistoryMessages.textMessage(
                location.url(),
                same ? job.requestHeader() : "",
                same ? job.responseHeader() : "",
                "Crimson Wasm: ZAP did not keep this body.\nSHA-256: "
                        + (entry.isPlaceholder() ? "not known" : entry.id())
                        + "\nSize: "
                        + entry.size()
                        + "\n");
    }

    /** Writes one text record for the stock passive rules. The record holds full secret values. */
    private void derivedRecord(ModuleEntry entry, AnalysisResult result, CaptureJob job) {
        WasmCore c = core.get();
        if (!c.settings().derivedRecords()
                || entry.derivedHistoryId() > 0
                || !HistoryMessages.isWebUrl(job.url())) {
            return;
        }
        try {
            String text =
                    c.engine().buildDerivedText(result, c.settings().derivedTextKb() * 1024);
            HttpMessage msg =
                    HistoryMessages.textMessage(
                            job.url(), job.requestHeader(), job.responseHeader(), text);
            HistoryReference ref =
                    new HistoryReference(
                            Model.getSingleton().getSession(),
                            HistoryReference.TYPE_ZAP_USER,
                            msg);
            ref.addTag(TAG_DERIVED);
            ref.setNote(
                    "Crimson Wasm derived record. It was never on the network. SHA-256: "
                            + entry.id());
            ExtensionHistory history =
                    Control.getSingleton()
                            .getExtensionLoader()
                            .getExtension(ExtensionHistory.class);
            if (history != null) {
                history.addHistory(ref);
            }
            c.inventory().update(entry.id(), m -> m.setDerivedHistoryId(ref.getHistoryId()));
        } catch (Exception e) {
            LOGGER.warn("Cannot write the derived record of {}", entry.id(), e);
        }
    }
}
