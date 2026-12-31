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
package com.crimsonwall.crimsonwasm;

import com.crimsonwall.crimsonwasm.alert.AlertType;
import com.crimsonwall.crimsonwasm.engine.AnalysisOptions;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Properties;
import java.util.Set;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The saved settings. The file is {@code <ZAP home>/crimsonwasm/settings.xml}. All methods are
 * thread safe.
 */
public final class WasmSettings {

    private static final Logger LOGGER = LogManager.getLogger(WasmSettings.class);
    private static final long MB = 1024L * 1024L;

    private final Path home;
    private final Properties values = new Properties();

    /**
     * Creates settings and reads the saved file.
     *
     * @param home the CrimsonWasm folder in the ZAP home folder
     */
    public WasmSettings(Path home) {
        this.home = home;
        load();
    }

    /** Returns the CrimsonWasm folder. */
    public Path home() {
        return home;
    }

    private Path file() {
        return home.resolve("settings.xml");
    }

    private synchronized void load() {
        if (!Files.isRegularFile(file())) {
            return;
        }
        try (InputStream in = Files.newInputStream(file())) {
            values.loadFromXML(in);
        } catch (IOException e) {
            LOGGER.warn("Cannot read the Crimson Wasm settings", e);
        }
    }

    /** Writes the settings to disk. */
    public synchronized void save() {
        try {
            Files.createDirectories(home);
            try (OutputStream out = Files.newOutputStream(file())) {
                values.storeToXML(out, "Crimson Wasm");
            }
        } catch (IOException e) {
            LOGGER.warn("Cannot save the Crimson Wasm settings", e);
        }
    }

    private synchronized int number(String key, int fallback, int min, int max) {
        try {
            int value = Integer.parseInt(values.getProperty(key, String.valueOf(fallback)).trim());
            return Math.max(min, Math.min(max, value));
        } catch (NumberFormatException e) {
            return fallback;
        }
    }

    private synchronized boolean flag(String key, boolean fallback) {
        return Boolean.parseBoolean(values.getProperty(key, String.valueOf(fallback)));
    }

    private synchronized void put(String key, Object value) {
        values.setProperty(key, String.valueOf(value));
    }

    public int maxModuleMb() {
        return number("maxModuleMb", 64, 1, 1024);
    }

    public void setMaxModuleMb(int value) {
        put("maxModuleMb", value);
    }

    public long maxModuleBytes() {
        return maxModuleMb() * MB;
    }

    public int queueMemoryMb() {
        return number("queueMemoryMb", 256, 16, 4096);
    }

    public void setQueueMemoryMb(int value) {
        put("queueMemoryMb", value);
    }

    public int maxStrings() {
        return number("maxStrings", 200_000, 100, 2_000_000);
    }

    public void setMaxStrings(int value) {
        put("maxStrings", value);
    }

    public int minStringLength() {
        return number("minStringLength", 6, 3, 100);
    }

    public void setMinStringLength(int value) {
        put("minStringLength", value);
    }

    public boolean includeCodeStrings() {
        return flag("includeCodeStrings", false);
    }

    public void setIncludeCodeStrings(boolean value) {
        put("includeCodeStrings", value);
    }

    public int analysisSeconds() {
        return number("analysisSeconds", 30, 1, 600);
    }

    public void setAnalysisSeconds(int value) {
        put("analysisSeconds", value);
    }

    public int storeLimitMb() {
        return number("storeLimitMb", 1024, 16, 1_000_000);
    }

    public void setStoreLimitMb(int value) {
        put("storeLimitMb", value);
    }

    public long storeLimitBytes() {
        return storeLimitMb() * MB;
    }

    public boolean derivedRecords() {
        return flag("derivedRecords", true);
    }

    public void setDerivedRecords(boolean value) {
        put("derivedRecords", value);
    }

    public int derivedTextKb() {
        return number("derivedTextKb", 1024, 1, 16_384);
    }

    public void setDerivedTextKb(int value) {
        put("derivedTextKb", value);
    }

    public boolean masking() {
        return flag("masking", true);
    }

    public void setMasking(boolean value) {
        put("masking", value);
    }

    public boolean osvEnabled() {
        return flag("osv.enabled", false);
    }

    public void setOsvEnabled(boolean value) {
        put("osv.enabled", value);
    }

    public int osvCacheDays() {
        return number("osv.cacheDays", 7, 1, 365);
    }

    public void setOsvCacheDays(int value) {
        put("osv.cacheDays", value);
    }

    /** Returns the name prefixes that the vulnerability lookup must not send, one on each line. */
    public synchronized String osvDenyPrefixes() {
        return values.getProperty("osv.deny", "");
    }

    public void setOsvDenyPrefixes(String value) {
        put("osv.deny", value == null ? "" : value);
    }

    /** Returns the denied prefixes in lower case, without empty lines. */
    public List<String> osvDenyList() {
        return osvDenyPrefixes()
                .lines()
                .map(line -> line.trim().toLowerCase(Locale.ROOT))
                .filter(line -> !line.isEmpty())
                .toList();
    }

    public boolean darkTheme() {
        return flag("darkTheme", true);
    }

    public void setDarkTheme(boolean value) {
        put("darkTheme", value);
    }

    /** Returns the module folder. The default is the modules folder below {@link #home()}. */
    public synchronized Path moduleFolder() {
        String value = values.getProperty("moduleFolder", "");
        return value.isBlank() ? home.resolve("modules") : Path.of(value);
    }

    public void setModuleFolder(Path folder) {
        put("moduleFolder", folder == null ? "" : folder.toAbsolutePath().toString());
    }

    /** Returns the alert types that are on. All types are on by default. */
    public Set<AlertType> enabledAlerts() {
        Set<AlertType> result = EnumSet.noneOf(AlertType.class);
        for (AlertType type : AlertType.values()) {
            if (flag("alert." + type.name(), true)) {
                result.add(type);
            }
        }
        return result;
    }

    public void setAlertEnabled(AlertType type, boolean enabled) {
        put("alert." + type.name(), enabled);
    }

    /** Returns the analysis settings for the engine. */
    public AnalysisOptions analysisOptions() {
        return new AnalysisOptions(
                minStringLength(),
                includeCodeStrings(),
                maxStrings(),
                analysisSeconds() * 1000L,
                maxModuleBytes());
    }
}
