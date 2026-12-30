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

import static com.crimsonwall.crimsonwasm.Fixtures.SECRET;
import static com.crimsonwall.crimsonwasm.Fixtures.secret;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;

import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import java.util.EnumSet;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.parosproxy.paros.core.scanner.Alert;

class AlertFactoryTest {

    private static ModuleEntry entry() {
        ModuleEntry entry = new ModuleEntry("d".repeat(64));
        entry.setFindings(List.of(secret(1, 2)));
        entry.setVersions(List.of(new VersionInfo("crimson-lib", "9.9.9", "text", "low", 0)));
        return entry;
    }

    @Test
    void buildsOneAlertForEachTypeThatMatches() {
        List<Alert> alerts = AlertFactory.build(entry(), EnumSet.allOf(AlertType.class));
        assertEquals(
                List.of("60700-1", "60700-2"),
                alerts.stream().map(Alert::getAlertRef).toList());
        assertEquals(Alert.RISK_HIGH, alerts.get(1).getRisk());
        // The finding detail holds the value in this fixture. Alerts must not use it.
        assertFalse(alerts.get(1).getOtherInfo().contains(SECRET));
        assertFalse(alerts.get(1).getEvidence().contains(SECRET));
    }

    @Test
    void lowConfidenceVersionsRaiseNothing() {
        assertEquals(
                0, AlertFactory.build(entry(), EnumSet.of(AlertType.VERSION)).size());
        ModuleEntry entry = entry();
        entry.setVersions(List.of(new VersionInfo("crimson-lib", "1.0.0", "p", "high", 0)));
        assertEquals(1, AlertFactory.build(entry, EnumSet.of(AlertType.VERSION)).size());
    }

    @Test
    void theVulnerabilityAlertNamesTheAdvisories() {
        ModuleEntry entry = new ModuleEntry("d".repeat(64));
        entry.setFindings(
                List.of(
                        new com.crimsonwall.crimsonwasm.model.Finding(
                                "osv",
                                com.crimsonwall.crimsonwasm.model.FindingCategory.VULNERABILITY,
                                com.crimsonwall.crimsonwasm.model.Severity.HIGH,
                                "Known vulnerable component",
                                "crimson-lib 1.2.3 (crates.io)",
                                1,
                                0,
                                "OSV ids: CW-ADVISORY-1")));
        List<Alert> alerts = AlertFactory.build(entry, EnumSet.of(AlertType.VULNERABILITY));
        assertEquals(1, alerts.size());
        org.junit.jupiter.api.Assertions.assertTrue(
                alerts.get(0).getOtherInfo().contains("CW-ADVISORY-1"));
    }
}
