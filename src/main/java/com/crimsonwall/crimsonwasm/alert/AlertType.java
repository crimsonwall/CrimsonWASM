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

import org.parosproxy.paros.core.scanner.Alert;

/** The seven alert types of the development plan. */
public enum AlertType {
    MODULE(1, Alert.RISK_INFO, Alert.CONFIDENCE_HIGH, 0),
    SECRET(2, Alert.RISK_MEDIUM, Alert.CONFIDENCE_MEDIUM, 540),
    DEBUG(3, Alert.RISK_LOW, Alert.CONFIDENCE_HIGH, 489),
    SOURCE_MAP(4, Alert.RISK_LOW, Alert.CONFIDENCE_HIGH, 540),
    BUILD_PATH(5, Alert.RISK_LOW, Alert.CONFIDENCE_MEDIUM, 200),
    INTERNAL_HOST(6, Alert.RISK_LOW, Alert.CONFIDENCE_MEDIUM, 200),
    VERSION(7, Alert.RISK_INFO, Alert.CONFIDENCE_HIGH, 200),
    VULNERABILITY(8, Alert.RISK_HIGH, Alert.CONFIDENCE_MEDIUM, 1395);

    private final int number;
    private final int risk;
    private final int confidence;
    private final int cwe;

    AlertType(int number, int risk, int confidence, int cwe) {
        this.number = number;
        this.risk = risk;
        this.confidence = confidence;
        this.cwe = cwe;
    }

    /** Returns the alert reference, for example 60700-2. */
    public String ref() {
        return "60700-" + number;
    }

    public int risk() {
        return risk;
    }

    public int confidence() {
        return confidence;
    }

    public int cwe() {
        return cwe;
    }

    /** Returns the message key part of this type. */
    public String key() {
        return "alert." + number;
    }
}
