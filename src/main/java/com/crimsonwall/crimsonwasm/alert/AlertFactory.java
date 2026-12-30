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
package com.crimsonwall.crimsonwasm.alert;

import com.crimsonwall.crimsonwasm.Msg;
import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.Severity;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.store.Masker;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import org.parosproxy.paros.core.scanner.Alert;

/** Builds the alerts of one module. There is one alert for each type. The URL is set later. */
public final class AlertFactory {

    private static final int PLUGIN_ID = 60700;
    private static final int MAX_EVIDENCE = 200;
    private static final int MAX_ITEMS = 50;

    private AlertFactory() {}

    private static FindingCategory category(AlertType type) {
        return switch (type) {
            case SECRET -> FindingCategory.SECRET;
            case DEBUG -> FindingCategory.DEBUG;
            case SOURCE_MAP -> FindingCategory.SOURCE_MAP;
            case BUILD_PATH -> FindingCategory.BUILD_PATH;
            case INTERNAL_HOST -> FindingCategory.INTERNAL_HOST;
            case VERSION -> FindingCategory.VERSION;
            case MODULE -> FindingCategory.MODULE;
            case VULNERABILITY -> FindingCategory.VULNERABILITY;
        };
    }

    /**
     * Builds the alerts.
     *
     * @param entry the module
     * @param enabled the types that are on
     * @return the alerts, without URL and message
     */
    public static List<Alert> build(ModuleEntry entry, Set<AlertType> enabled) {
        Masker masker = new Masker(entry.findings(), null);
        List<Alert> alerts = new ArrayList<>();
        for (AlertType type : AlertType.values()) {
            if (!enabled.contains(type)) {
                continue;
            }
            FindingCategory category = category(type);
            List<Finding> findings =
                    entry.findings().stream().filter(f -> f.category() == category).toList();
            StringBuilder info = new StringBuilder();
            info.append("SHA-256: ").append(entry.isPlaceholder() ? "not known" : entry.id());
            info.append("\nSize: ").append(entry.size());
            info.append("\nKind: ").append(entry.kind().name());
            if (!entry.toolchain().isEmpty()) {
                info.append("\nToolchain: ").append(entry.toolchain());
            }
            String evidence = "";
            int risk = type.risk();
            List<VersionInfo> versions = List.of();
            if (type == AlertType.VERSION) {
                // A generic low confidence match never raises an alert.
                versions =
                        entry.versions().stream()
                                .filter(v -> !"low".equalsIgnoreCase(v.confidence()))
                                .toList();
                versions.stream()
                        .limit(MAX_ITEMS)
                        .forEach(
                                v ->
                                        info.append("\n- ")
                                                .append(v.component())
                                                .append(' ')
                                                .append(v.version())
                                                .append(" (")
                                                .append(v.source())
                                                .append(')'));
                if (!versions.isEmpty()) {
                    evidence = versions.get(0).component() + " " + versions.get(0).version();
                }
            }
            if (type != AlertType.MODULE && findings.isEmpty() && versions.isEmpty()) {
                continue;
            }
            for (Finding f : findings.stream().limit(MAX_ITEMS).toList()) {
                info.append("\n- ")
                        .append(f.title())
                        .append(": ")
                        .append(masker.mask(f.maskedEvidence()));
                if (f.offset() >= 0) {
                    info.append(" (offset ").append(f.offset()).append(')');
                }
                // The advisory ids tell the reader what to fix. They hold no secret.
                if (type == AlertType.VULNERABILITY) {
                    info.append("\n  ").append(f.detail());
                }
            }
            if (findings.size() > MAX_ITEMS) {
                info.append("\n- ").append(findings.size() - MAX_ITEMS).append(" more");
            }
            if (!findings.isEmpty()) {
                evidence = masker.mask(findings.get(0).maskedEvidence());
            }
            if (type == AlertType.SECRET
                    && findings.stream().anyMatch(f -> f.severity() == Severity.HIGH)) {
                risk = Alert.RISK_HIGH;
            }
            Alert alert = new Alert(PLUGIN_ID);
            alert.setAlertRef(type.ref());
            alert.setName(Msg.get(type.key() + ".name"));
            alert.setRisk(risk);
            alert.setConfidence(type.confidence());
            alert.setDescription(Msg.get(type.key() + ".desc"));
            alert.setSolution(Msg.get(type.key() + ".solution"));
            alert.setReference("https://webassembly.org/docs/security/");
            alert.setCweId(type.cwe());
            alert.setEvidence(
                    evidence.length() > MAX_EVIDENCE
                            ? evidence.substring(0, MAX_EVIDENCE)
                            : evidence);
            alert.setOtherInfo(info.toString());
            alert.setSource(Alert.Source.PASSIVE);
            alerts.add(alert);
        }
        return alerts;
    }
}
