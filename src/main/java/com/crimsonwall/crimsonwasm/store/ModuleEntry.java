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
package com.crimsonwall.crimsonwasm.store;

import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import java.util.ArrayList;
import java.util.List;

/**
 * One module in the inventory. The id is the SHA-256 value. A placeholder entry has an id that
 * starts with {@code url-}, because ZAP did not get its bytes. The {@link Inventory} guards all
 * access, and callers get copies.
 */
public final class ModuleEntry {

    /** The id prefix of entries without bytes. */
    public static final String PLACEHOLDER_PREFIX = "url-";

    private final String id;
    private long size;
    private ModuleKind kind = ModuleKind.UNKNOWN;
    private ModuleState state = ModuleState.NOT_ANALYSED;
    private String name = "";
    private String toolchain = "";
    private String toolchainReason = "";
    private boolean partial;
    private long firstSeen;
    private long lastSeen;
    private String notes = "";
    private int derivedHistoryId;
    private String assemblyName = "";
    private String assemblyVersion = "";
    private int functionCount;
    private List<VersionInfo> versions = new ArrayList<>();
    private List<String> warnings = new ArrayList<>();
    private List<Finding> findings = new ArrayList<>();
    private List<Location> locations = new ArrayList<>();

    public ModuleEntry(String id) {
        this.id = id;
    }

    /** Returns a deep enough copy. All list items are immutable records. */
    public ModuleEntry copy() {
        ModuleEntry c = new ModuleEntry(id);
        c.size = size;
        c.kind = kind;
        c.state = state;
        c.name = name;
        c.toolchain = toolchain;
        c.toolchainReason = toolchainReason;
        c.partial = partial;
        c.firstSeen = firstSeen;
        c.lastSeen = lastSeen;
        c.notes = notes;
        c.derivedHistoryId = derivedHistoryId;
        c.assemblyName = assemblyName;
        c.assemblyVersion = assemblyVersion;
        c.functionCount = functionCount;
        c.versions = new ArrayList<>(versions);
        c.warnings = new ArrayList<>(warnings);
        c.findings = new ArrayList<>(findings);
        c.locations = new ArrayList<>(locations);
        return c;
    }

    public String id() {
        return id;
    }

    public boolean isPlaceholder() {
        return id.startsWith(PLACEHOLDER_PREFIX);
    }

    /** Returns true for names of well known .NET framework assemblies. */
    public boolean isFrameworkAssembly() {
        String n = assemblyName.isEmpty() ? name : assemblyName;
        return n.startsWith("System.")
                || n.startsWith("Microsoft.")
                || "mscorlib".equals(n)
                || "netstandard".equals(n)
                || "System".equals(n);
    }

    public long size() {
        return size;
    }

    public void setSize(long value) {
        size = value;
    }

    public ModuleKind kind() {
        return kind;
    }

    public void setKind(ModuleKind value) {
        kind = value;
    }

    public ModuleState state() {
        return state;
    }

    public void setState(ModuleState value) {
        state = value;
    }

    public String name() {
        return name;
    }

    public void setName(String value) {
        name = value == null ? "" : value;
    }

    public String toolchain() {
        return toolchain;
    }

    public void setToolchain(String value) {
        toolchain = value == null ? "" : value;
    }

    public String toolchainReason() {
        return toolchainReason;
    }

    public void setToolchainReason(String value) {
        toolchainReason = value == null ? "" : value;
    }

    public boolean partial() {
        return partial;
    }

    public void setPartial(boolean value) {
        partial = value;
    }

    public long firstSeen() {
        return firstSeen;
    }

    public void setFirstSeen(long value) {
        firstSeen = value;
    }

    public long lastSeen() {
        return lastSeen;
    }

    public void setLastSeen(long value) {
        lastSeen = value;
    }

    public String notes() {
        return notes;
    }

    public void setNotes(String value) {
        notes = value == null ? "" : value;
    }

    public int derivedHistoryId() {
        return derivedHistoryId;
    }

    public void setDerivedHistoryId(int value) {
        derivedHistoryId = value;
    }

    public String assemblyName() {
        return assemblyName;
    }

    public void setAssemblyName(String value) {
        assemblyName = value == null ? "" : value;
    }

    public String assemblyVersion() {
        return assemblyVersion;
    }

    public void setAssemblyVersion(String value) {
        assemblyVersion = value == null ? "" : value;
    }

    public int functionCount() {
        return functionCount;
    }

    public void setFunctionCount(int value) {
        functionCount = value;
    }

    public List<VersionInfo> versions() {
        return versions;
    }

    public void setVersions(List<VersionInfo> value) {
        versions = new ArrayList<>(value);
    }

    public List<String> warnings() {
        return warnings;
    }

    public void setWarnings(List<String> value) {
        warnings = new ArrayList<>(value);
    }

    public List<Finding> findings() {
        return findings;
    }

    public void setFindings(List<Finding> value) {
        findings = new ArrayList<>(value);
    }

    public List<Location> locations() {
        return locations;
    }

    public void setLocations(List<Location> value) {
        locations = new ArrayList<>(value);
    }

    /** Returns the total number of sightings. */
    public int hitCount() {
        return locations.stream().mapToInt(Location::hits).sum();
    }
}
