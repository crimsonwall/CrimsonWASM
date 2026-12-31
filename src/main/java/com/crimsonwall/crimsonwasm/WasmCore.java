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

import com.crimsonwall.crimsonwasm.capture.CaptureJob;
import com.crimsonwall.crimsonwasm.capture.CaptureWorker;
import com.crimsonwall.crimsonwasm.capture.Effects;
import com.crimsonwall.crimsonwasm.capture.Intake;
import com.crimsonwall.crimsonwasm.engine.WasmEngine;
import com.crimsonwall.crimsonwasm.osv.HttpOsvTransport;
import com.crimsonwall.crimsonwasm.osv.OsvCache;
import com.crimsonwall.crimsonwasm.osv.OsvClient;
import com.crimsonwall.crimsonwasm.osv.OsvTransport;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.model.WasmString;
import com.crimsonwall.crimsonwasm.store.Exporter;
import com.crimsonwall.crimsonwasm.store.FileStore;
import com.crimsonwall.crimsonwasm.store.Inventory;
import com.crimsonwall.crimsonwasm.store.Location;
import com.crimsonwall.crimsonwasm.store.Masker;
import com.crimsonwall.crimsonwasm.store.ModuleEntry;
import com.crimsonwall.crimsonwasm.store.ModuleState;
import com.crimsonwall.crimsonwasm.store.ResultCache;
import com.crimsonwall.crimsonwasm.store.SecretRules;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicLong;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.ReentrantLock;
import java.util.function.IntFunction;
import java.util.stream.Collectors;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

/**
 * The part of the add-on that works without the UI and without the ZAP model. It owns the queue, the
 * inventory, the file store and the analysis. The extension, the API and the UI use it.
 */
public final class WasmCore {

    private static final Logger LOGGER = LogManager.getLogger(WasmCore.class);

    /** The version of the maps of the Java API. */
    public static final int API_VERSION = 1;

    private final WasmSettings settings;
    private final SecretRules rules;
    private final Inventory inventory = new Inventory();
    private final ResultCache cache = new ResultCache();
    private final WasmEngine engine = new WasmEngine();
    private final OsvClient osv;
    private final Set<String> knownUrls = ConcurrentHashMap.newKeySet();
    private final AtomicLong generation = new AtomicLong();

    /** Guards each write of a job. A session change uses it too. */
    private final ReentrantLock sessionLock = new ReentrantLock();

    /** The longest wait for a running write when the session changes. */
    private static final long SESSION_WAIT_MILLIS = 5_000;
    private final CaptureWorker worker;
    private final FileStore fileStore;
    private final Effects effects;
    private final IntFunction<byte[]> historyBytes;

    /**
     * Creates the core.
     *
     * @param home the CrimsonWasm folder
     * @param effects the actions after a capture
     * @param historyBytes returns the decoded response body of a history id, or null
     */
    public WasmCore(Path home, Effects effects, IntFunction<byte[]> historyBytes) {
        this(home, effects, historyBytes, new HttpOsvTransport(8000));
    }

    /**
     * Creates the core with a transport for the vulnerability lookup.
     *
     * @param home the CrimsonWasm folder
     * @param effects the actions after a capture
     * @param historyBytes returns the decoded response body of a history id, or null
     * @param transport sends the lookup requests
     */
    public WasmCore(
            Path home,
            Effects effects,
            IntFunction<byte[]> historyBytes,
            OsvTransport transport) {
        this.settings = new WasmSettings(home);
        this.osv =
                new OsvClient(
                        transport,
                        new OsvCache(home.resolve("osv-cache.json"), settings.osvCacheDays()));
        this.rules = new SecretRules(home);
        this.effects = effects;
        this.historyBytes = historyBytes;
        Path folder = settings.moduleFolder();
        // Create the default folder only. A missing user folder turns file storage off.
        this.fileStore =
                new FileStore(
                        folder,
                        settings.storeLimitBytes(),
                        folder.equals(home.resolve("modules")));
        this.worker =
                new CaptureWorker(this::process, () -> settings.queueMemoryMb() * 1024L * 1024L);
    }

    public WasmSettings settings() {
        return settings;
    }

    public SecretRules rules() {
        return rules;
    }

    public Inventory inventory() {
        return inventory;
    }

    public FileStore fileStore() {
        return fileStore;
    }

    public CaptureWorker worker() {
        return worker;
    }

    public WasmEngine engine() {
        return engine;
    }

    /** Returns true when the inventory knows the URL. */
    public boolean knowsUrl(String url) {
        return knownUrls.contains(url);
    }

    /** Takes a job from a proxy or sender thread. It never waits. */
    public void offer(CaptureJob job) {
        if (job != null) {
            worker.offer(Intake.stamp(job, generation.get()));
        }
    }

    /** Takes a job from a background thread. It waits when the queue is full. */
    public void offerAndWait(CaptureJob job) throws InterruptedException {
        if (job != null) {
            worker.put(Intake.stamp(job, generation.get()));
        }
    }

    /**
     * Takes a module from another component.
     *
     * @param data the module bytes
     * @param sourceUrl the origin, can be empty
     * @return the SHA-256 value, or null when the data is not a module
     */
    public String submit(byte[] data, String sourceUrl) {
        if (data == null
                || !(WasmEngine.looksLikeWasm(data) || WasmEngine.looksLikeDotNet(data))
                || data.length > settings.maxModuleBytes()) {
            return null;
        }
        byte[] copy = data.clone();
        offer(
                new CaptureJob(
                        copy, List.of(), sourceUrl == null ? "" : sourceUrl, "GET", 200, "", "", 0,
                        "submit", "", "", System.currentTimeMillis(), 0));
        return WasmEngine.sha256(copy);
    }

    /** The inputs of one masker. */
    private record MaskerKey(String id, int rules, int findings, boolean bytes) {}

    /** The largest number of maskers in memory. */
    private static final int MAX_MASKERS = 32;

    private final Map<MaskerKey, Masker> maskers =
            new LinkedHashMap<>(16, 0.75f, true) {
                @Override
                protected boolean removeEldestEntry(Map.Entry<MaskerKey, Masker> eldest) {
                    return size() > MAX_MASKERS;
                }
            };

    /** Removes the maskers, because they hold secret values of the old session. */
    private void clearMaskers() {
        synchronized (maskers) {
            maskers.clear();
        }
    }

    private static String nameOf(String url) {
        return Exporter.baseName(url);
    }

    private static Location location(CaptureJob job) {
        return new Location(
                job.url(), job.method(), job.status(), job.contentType(), job.referer(),
                job.historyId(), job.source(), job.time(), job.time(), 1);
    }

    private static ModuleEntry placeholder(CaptureJob job, ModuleState state) {
        String key = WasmEngine.sha256(job.url().getBytes(StandardCharsets.UTF_8));
        ModuleEntry entry = new ModuleEntry(ModuleEntry.PLACEHOLDER_PREFIX + key.substring(0, 40));
        entry.setName(nameOf(job.url()));
        entry.setState(state);
        return entry;
    }

    /**
     * Runs a step only when the job belongs to the current session. A session change waits for the
     * step.
     *
     * @param jobGeneration the generation of the job
     * @param step the write or effect
     * @return true when the step ran
     */
    public boolean ifCurrent(long jobGeneration, Runnable step) {
        sessionLock.lock();
        try {
            if (jobGeneration != generation.get()) {
                return false;
            }
            step.run();
            return true;
        } finally {
            sessionLock.unlock();
        }
    }

    private void add(ModuleEntry template, CaptureJob job) {
        Location location = location(job);
        AtomicReference<Inventory.Added> added = new AtomicReference<>();
        ifCurrent(
                job.generation(),
                () -> {
                    added.set(inventory.addLocation(template, location));
                    knownUrls.add(job.url());
                });
        if (added.get() != null && added.get() != Inventory.Added.DUPLICATE) {
            ModuleEntry entry = inventory.get(template.id());
            if (entry != null) {
                effects.located(entry, location, job, added.get());
            }
        }
    }

    /** Processes one job. The worker thread calls this method. */
    void process(CaptureJob job) {
        if (job.generation() != generation.get()) {
            return;
        }
        if (job.status() == 304) {
            String known = inventory.moduleIdForUrl(job.url());
            if (known != null) {
                add(new ModuleEntry(known), job);
            } else if (job.url().split("[?#]", 2)[0].matches("(?i).*\\.(wasm|dll)(\\.gz)?")) {
                add(placeholder(job, ModuleState.NOT_CAPTURED), job);
            }
            return;
        }
        if (job.body() == null) {
            // The bytes can differ from a known module, so the entry is separate.
            add(placeholder(job, ModuleState.NOT_ANALYSED), job);
            return;
        }
        Intake.Decoded decoded = Intake.decode(job, settings.maxModuleBytes());
        byte[] data = decoded.data();
        if (data == null) {
            if (job.url().split("[?#]", 2)[0].matches("(?i).*\\.(wasm|dll)")) {
                ModuleEntry entry = placeholder(job, ModuleState.FAILED);
                entry.setWarnings(List.of("Damaged or unsupported content encoding"));
                add(entry, job);
            }
            return;
        }
        boolean wasm = WasmEngine.looksLikeWasm(data);
        if (!wasm && !WasmEngine.looksLikeDotNet(data)) {
            return;
        }
        if (decoded.tooLarge()) {
            ModuleEntry entry = placeholder(job, ModuleState.TOO_LARGE);
            entry.setKind(wasm ? ModuleKind.WASM : ModuleKind.DOTNET_PE);
            // A compressed body stops at the limit, so its full size is not known.
            entry.setSize(job.encodings().isEmpty() ? data.length : 0);
            add(entry, job);
            return;
        }
        String sha = WasmEngine.sha256(data);
        if (inventory.hasHistoryLocation(sha, job.url(), job.historyId())) {
            return;
        }
        ModuleEntry known = inventory.get(sha);
        if (known != null && known.state() == ModuleState.ANALYSED) {
            if (ifCurrent(
                    job.generation(),
                    () -> {
                        fileStore.write(sha, data);
                        removePlaceholder(job);
                    })) {
                add(known, job);
            }
            return;
        }

        AnalysisResult result = analyse(data);
        // A native Windows DLL also starts with MZ. The engine gives it the unknown kind.
        if (result != null && result.kind() == ModuleKind.UNKNOWN) {
            return;
        }
        ModuleEntry entry = new ModuleEntry(sha);
        entry.setName(nameOf(job.url()));
        entry.setSize(data.length);
        if (result == null) {
            entry.setKind(wasm ? ModuleKind.WASM : ModuleKind.DOTNET_PE);
            entry.setState(ModuleState.FAILED);
        } else {
            fill(entry, result);
            // Do not send names of a closed session.
            if (settings.osvEnabled() && job.generation() == generation.get()) {
                lookUp(entry, result);
            }
            // The lookup needs the real names, so mask after it.
            hideSecrets(entry, result, data);
        }
        addCaptureWarnings(entry, job);
        Location location = location(job);
        AtomicReference<Inventory.Added> added = new AtomicReference<>();
        // The analysis can be slow. The user can change the session in that time.
        boolean current =
                ifCurrent(
                        job.generation(),
                        () -> {
                            if (result != null) {
                                cache.put(sha, result);
                            }
                            fileStore.write(sha, data);
                            removePlaceholder(job);
                            added.set(inventory.addLocation(entry, location));
                            knownUrls.add(job.url());
                            if (known != null && result != null) {
                                // The entry existed without an analysis.
                                inventory.update(sha, m -> applyAnalysis(m, entry));
                            }
                        });
        if (!current) {
            return;
        }
        // The analysed() call raises the alerts for all URLs, so a known module skips located().
        ModuleEntry stored = inventory.get(sha);
        if (stored != null
                && added.get() != Inventory.Added.DUPLICATE
                && (known == null || result == null)) {
            effects.located(stored, location, job, added.get());
        }
        stored = inventory.get(sha);
        if (result != null && stored != null && job.generation() == generation.get()) {
            effects.analysed(stored, result, data, job);
        }
    }

    /** Adds the known vulnerabilities to an entry. One bad lookup must not stop the analysis. */
    private void lookUp(ModuleEntry entry, AnalysisResult result) {
        try {
            List<Finding> vulnerabilities = osv.lookup(result, settings.osvDenyList());
            if (!vulnerabilities.isEmpty()) {
                List<Finding> all = new ArrayList<>(entry.findings());
                all.addAll(vulnerabilities);
                entry.setFindings(all);
            }
        } catch (RuntimeException e) {
            LOGGER.debug("OSV lookup failed for {}: {}", entry.id(), e.getMessage());
        }
    }

    /** Copies the new analysis into a stored entry. The notes and locations stay. */
    private static void applyAnalysis(ModuleEntry target, ModuleEntry source) {
        target.setState(source.state());
        target.setKind(source.kind());
        target.setSize(source.size());
        target.setPartial(source.partial());
        target.setToolchain(source.toolchain());
        target.setToolchainReason(source.toolchainReason());
        target.setFunctionCount(source.functionCount());
        target.setVersions(source.versions());
        // The source also holds the capture warnings and the OSV findings.
        target.setWarnings(source.warnings());
        target.setFindings(source.findings());
        target.setAssemblyName(source.assemblyName());
        target.setAssemblyVersion(source.assemblyVersion());
    }

    /** Adds warnings for a partial response, and for a wrong content type or file name. */
    private static void addCaptureWarnings(ModuleEntry entry, CaptureJob job) {
        List<String> warnings = new ArrayList<>(entry.warnings());
        if (job.status() == 206) {
            entry.setPartial(true);
            warnings.add(Msg.get("warning.partial"));
        }
        if (entry.kind() == ModuleKind.WASM && !job.contentType().isEmpty()) {
            if (!job.contentType().toLowerCase(java.util.Locale.ROOT).startsWith("application/wasm")) {
                warnings.add(Msg.get("warning.type", job.contentType()));
            }
            String path = job.url().split("[?#]", 2)[0].toLowerCase(java.util.Locale.ROOT);
            if (!path.endsWith(".wasm") && !path.endsWith(".wasm.gz")) {
                warnings.add(Msg.get("warning.name"));
            }
        }
        entry.setWarnings(warnings);
    }

    private void removePlaceholder(CaptureJob job) {
        inventory.remove(placeholder(job, ModuleState.NOT_CAPTURED).id());
    }

    private void fill(ModuleEntry entry, AnalysisResult result) {
        entry.setState(ModuleState.ANALYSED);
        entry.setKind(result.kind());
        entry.setSize(result.size());
        entry.setPartial(result.partial());
        entry.setToolchain(result.toolchain());
        entry.setToolchainReason(result.toolchainReason());
        entry.setFunctionCount(result.functionCount());
        entry.setVersions(result.versions());
        entry.setWarnings(result.warnings());
        entry.setFindings(rules.apply(result));
        if (result.dotNet() != null) {
            entry.setAssemblyName(result.dotNet().assemblyName());
            entry.setAssemblyVersion(result.dotNet().assemblyVersion());
        }
    }

    private AnalysisResult analyse(byte[] data) {
        try {
            return engine.analyze(
                    data, settings.analysisOptions(), rules.builtInRules(), rules.userRules());
        } catch (RuntimeException | StackOverflowError | OutOfMemoryError e) {
            LOGGER.warn("The analysis failed", e);
            return null;
        }
    }

    /** Returns the bytes of a module from the file store or the history, or null. */
    public byte[] bytes(String id) {
        ModuleEntry entry = inventory.get(id);
        if (entry == null || entry.isPlaceholder()) {
            return null;
        }
        byte[] data = fileStore.read(id);
        if (data != null) {
            return data;
        }
        for (Location location : entry.locations()) {
            if (location.historyId() > 0 && location.status() != 304) {
                data = historyBytes.apply(location.historyId());
                if (data != null && WasmEngine.sha256(data).equals(id)) {
                    return data;
                }
            }
        }
        return null;
    }

    /**
     * Returns the full result of a module. It analyses the bytes again when the result is not in
     * memory. Do not call this on the Swing thread.
     *
     * @return the result, or null when the bytes are not available
     */
    public AnalysisResult analysis(String id) {
        AnalysisResult result = cache.get(id);
        if (result == null) {
            byte[] data = bytes(id);
            if (data == null) {
                return null;
            }
            result = analyse(data);
            if (result != null) {
                cache.put(id, result);
            }
        }
        return result;
    }

    /** Returns the masker of a module. */
    public Masker masker(String id, byte[] data) {
        ModuleEntry entry = inventory.get(id);
        List<Finding> findings = entry == null ? List.of() : entry.findings();
        // A new masker reads all module text, so keep the last few maskers.
        MaskerKey key = new MaskerKey(id, rules.revision(), findings.hashCode(), data != null);
        synchronized (maskers) {
            Masker cached = maskers.get(key);
            if (cached != null) {
                return cached;
            }
        }
        AnalysisResult result = cache.get(id);
        Masker masker =
                new Masker(
                        findings,
                        data,
                        rules.maskRules(),
                        result == null ? List.of() : result.strings());
        synchronized (maskers) {
            maskers.put(key, masker);
        }
        return masker;
    }

    /**
     * Masks the secrets in the module text that an entry stores. The alerts, the events, the API
     * and the database read this text without the module bytes.
     */
    private void hideSecrets(ModuleEntry entry, AnalysisResult result, byte[] data) {
        Masker masker =
                new Masker(entry.findings(), data, rules.maskRules(), result.strings());
        entry.setFindings(
                entry.findings().stream()
                        .map(
                                f ->
                                        new Finding(
                                                f.ruleId(),
                                                f.category(),
                                                f.severity(),
                                                masker.mask(f.title()),
                                                masker.mask(f.maskedEvidence()),
                                                f.offset(),
                                                f.length(),
                                                masker.mask(f.detail())))
                        .toList());
        entry.setVersions(
                entry.versions().stream()
                        .map(
                                v ->
                                        new VersionInfo(
                                                masker.mask(v.component()),
                                                masker.mask(v.version()),
                                                masker.mask(v.source()),
                                                v.confidence(),
                                                v.offset()))
                        .toList());
        entry.setWarnings(entry.warnings().stream().map(masker::mask).toList());
        entry.setToolchain(masker.mask(entry.toolchain()));
        entry.setToolchainReason(masker.mask(entry.toolchainReason()));
        entry.setAssemblyName(masker.mask(entry.assemblyName()));
        entry.setAssemblyVersion(masker.mask(entry.assemblyVersion()));
        // The first view of the module can then use this masker.
        synchronized (maskers) {
            maskers.put(
                    new MaskerKey(entry.id(), rules.revision(), entry.findings().hashCode(), true),
                    masker);
        }
    }

    /** Loads the saved inventory of the current session. */
    public void load() {
        inventory.load();
        knownUrls.clear();
        inventory.modules().forEach(m -> m.locations().forEach(l -> knownUrls.add(l.url())));
    }

    /** Drops all work and memory data before the session changes. */
    public void sessionClosing() {
        stopWrites(
                () -> {
                    worker.clear();
                    cache.clear();
                    clearMaskers();
                    knownUrls.clear();
                    inventory.unload();
                });
    }

    /**
     * Makes all older jobs stale, then runs the change. It waits for a running write. The wait has a
     * limit, because an effect can need the Swing thread that calls this method.
     */
    private void stopWrites(Runnable change) {
        generation.incrementAndGet();
        boolean locked = false;
        try {
            locked = sessionLock.tryLock(SESSION_WAIT_MILLIS, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
        try {
            change.run();
        } finally {
            if (locked) {
                sessionLock.unlock();
            }
        }
    }

    /** Deletes the inventory of the current session. */
    public void clear() {
        stopWrites(
                () -> {
                    worker.clear();
                    cache.clear();
                    clearMaskers();
                    knownUrls.clear();
                    inventory.clear();
                });
    }

    /** Deletes module files that this session does not use. */
    public int deleteUnusedFiles() {
        return fileStore.deleteUnused(
                inventory.modules().stream().map(ModuleEntry::id).collect(Collectors.toSet()));
    }

    /**
     * Changes the module folder and saves the setting.
     *
     * @return the number of moved files
     * @throws IOException when the folder is not usable
     */
    public int setModuleFolder(Path folder, boolean move) throws IOException {
        int moved = fileStore.changeFolder(folder.toAbsolutePath(), move);
        settings.setModuleFolder(folder);
        settings.save();
        return moved;
    }

    public void shutdown() {
        // A job that still runs must not write after the unload.
        stopWrites(cache::clear);
        worker.stop();
    }

    // The methods below return JDK types only. Other add-ons call them without a dependency.

    private Map<String, Object> moduleMap(ModuleEntry e) {
        Map<String, Object> m = new LinkedHashMap<>();
        m.put("apiVersion", API_VERSION);
        m.put("sha256", e.id());
        m.put("name", e.name());
        m.put("size", e.size());
        m.put("kind", e.kind().name());
        m.put("state", e.state().name());
        m.put("toolchain", e.toolchain());
        m.put("partial", e.partial());
        m.put("assembly", e.assemblyName());
        m.put("assemblyVersion", e.assemblyVersion());
        m.put("findings", e.findings().size());
        m.put("locations", e.locations().size());
        m.put("firstSeen", e.firstSeen());
        m.put("lastSeen", e.lastSeen());
        m.put("urls", e.locations().stream().map(Location::url).distinct().toList());
        return m;
    }

    public List<Map<String, Object>> listModules() {
        return inventory.modules().stream().map(this::moduleMap).toList();
    }

    public Map<String, Object> getModule(String sha256) {
        ModuleEntry entry = inventory.get(sha256);
        return entry == null ? null : moduleMap(entry);
    }

    /** Returns the text document of a module, with masked secrets. */
    public String decodedText(String id, boolean reveal) {
        AnalysisResult result = analysis(id);
        if (result == null) {
            return null;
        }
        int max = settings.derivedTextKb() * 1024;
        if (reveal) {
            return engine.buildDerivedText(result, max);
        }
        Masker masker = masker(id, bytes(id));
        // Mask each string first, because a key body can fill many strings.
        List<WasmString> safe =
                result.strings().stream()
                        .map(
                                s ->
                                        new WasmString(
                                                masker.mask(s),
                                                s.offset(),
                                                masker.mask(s.section()),
                                                s.encoding()))
                        .toList();
        return masker.mask(engine.buildDerivedText(withStrings(result, safe), max));
    }

    /** Returns a copy of the result with other strings. */
    private static AnalysisResult withStrings(AnalysisResult r, List<WasmString> strings) {
        return new AnalysisResult(
                r.sha256(), r.size(), r.kind(), r.wasmVersion(), r.partial(), r.warnings(),
                r.sections(), r.imports(), r.exports(), r.functionCount(), r.memory(), r.table(),
                r.startFunction(), r.customSections(), r.toolchain(), r.toolchainReason(),
                r.versions(), strings, r.findings(), r.dotNet());
    }

    /** Returns one page of strings, with masked secrets. */
    public List<Map<String, Object>> getStrings(String id, int start, int count, boolean reveal) {
        AnalysisResult result = analysis(id);
        List<Map<String, Object>> list = new ArrayList<>();
        if (result == null) {
            return list;
        }
        Masker masker = masker(id, bytes(id));
        List<WasmString> strings = result.strings();
        int from = Math.max(0, Math.min(start, strings.size()));
        int to = (int) Math.min(strings.size(), from + (long) Math.max(0, count));
        for (WasmString s : strings.subList(from, to)) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("apiVersion", API_VERSION);
            m.put("offset", s.offset());
            m.put("section", reveal ? s.section() : masker.mask(s.section()));
            m.put("encoding", s.encoding());
            m.put("value", reveal ? s.value() : masker.mask(s));
            list.add(m);
        }
        return list;
    }

    /** Returns the findings of a module, with masked evidence. */
    public List<Map<String, Object>> getFindings(String id, boolean reveal) {
        ModuleEntry entry = inventory.get(id);
        List<Map<String, Object>> list = new ArrayList<>();
        if (entry == null) {
            return list;
        }
        byte[] data = bytes(id);
        Masker masker = masker(id, data);
        for (Finding f : entry.findings()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("apiVersion", API_VERSION);
            m.put("ruleId", f.ruleId());
            m.put("category", f.category().name());
            m.put("severity", f.severity().name());
            m.put("title", f.title());
            m.put("evidence", Exporter.evidence(f, masker, data, reveal));
            m.put("offset", f.offset());
            m.put("length", f.length());
            list.add(m);
        }
        return list;
    }
}
