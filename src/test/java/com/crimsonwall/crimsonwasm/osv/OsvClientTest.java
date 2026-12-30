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
package com.crimsonwall.crimsonwasm.osv;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.DotNetInfo;
import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.Limits;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** Checks the OSV lookup, its ecosystem mapping and its cache. */
class OsvClientTest {

    /** A transport that returns a fixed answer and counts the calls. */
    private static final class FakeTransport implements OsvTransport {
        final AtomicInteger calls = new AtomicInteger();
        final List<String> bodies = new ArrayList<>();
        String response;

        FakeTransport(String response) {
            this.response = response;
        }

        @Override
        public String postJson(String url, String body) {
            calls.incrementAndGet();
            bodies.add(body);
            return response;
        }
    }

    private static AnalysisResult rustResult() {
        return new AnalysisResult(
                "CW-sha", 10, ModuleKind.WASM, 1, false, List.of(), List.of(), List.of(),
                List.of(), 0, new Limits(0, -1), new Limits(0, -1), -1, List.of(), "Rust", "",
                List.of(
                        new VersionInfo("crimson-lib", "1.2.3", "cargo path", "high", 42),
                        new VersionInfo("safe-lib", "9.9.9", "cargo path", "high", 50),
                        new VersionInfo("ignore-me", "1.0", "generic text", "low", 60)),
                List.of(), List.of(), null);
    }

    @Test
    void mapsEcosystemsAndSkipsLowConfidence() {
        List<Component> components = OsvEcosystem.components(rustResult());
        assertEquals(2, components.size());
        assertTrue(components.stream().allMatch(c -> c.ecosystem().equals("crates.io")));
    }

    @Test
    void mapsDotNetReferencesToNuGet() {
        AnalysisResult net =
                new AnalysisResult(
                        "CW-sha", 10, ModuleKind.DOTNET_PE, 0, false, List.of(), List.of(),
                        List.of(), List.of(), 0, new Limits(0, -1), new Limits(0, -1), -1,
                        List.of(), ".NET", "", List.of(), List.of(), List.of(),
                        new DotNetInfo(
                                true, -1, "crimson-app", "1.0.0", "", ".NET 8",
                                List.of("System.Text.Json 8.0.0"), List.of()));
        List<Component> components = OsvEcosystem.components(net);
        assertTrue(components.stream().anyMatch(c -> c.name().equals("System.Text.Json")
                && c.ecosystem().equals("NuGet") && c.version().equals("8.0.0")));
    }

    @Test
    void raisesAFindingForAVulnerableComponentOnly() {
        // The first query has a vulnerability. The second is clean.
        String response =
                "{\"results\":[{\"vulns\":[{\"id\":\"RUSTSEC-2026-0001\"}]},{}]}";
        FakeTransport transport = new FakeTransport(response);
        OsvCache cache = new OsvCache(null, 7);
        OsvClient client = new OsvClient(transport, cache);
        List<Finding> findings = client.lookup(rustResult());
        assertEquals(1, findings.size());
        Finding f = findings.get(0);
        assertEquals(FindingCategory.VULNERABILITY, f.category());
        assertTrue(f.detail().contains("RUSTSEC-2026-0001"));
        assertTrue(f.maskedEvidence().contains("crimson-lib 1.2.3"));
        assertEquals(42, f.offset());
    }

    @Test
    void usesTheCacheSoTheServiceIsNotAskedAgain(@TempDir Path dir) {
        String response =
                "{\"results\":[{\"vulns\":[{\"id\":\"RUSTSEC-2026-0001\"}]},{}]}";
        FakeTransport transport = new FakeTransport(response);
        OsvCache cache = new OsvCache(dir.resolve("osv-cache.json"), 7);
        OsvClient client = new OsvClient(transport, cache);
        client.lookup(rustResult());
        int afterFirst = transport.calls.get();
        // A second lookup of the same versions must not ask the service again.
        client.lookup(rustResult());
        assertEquals(afterFirst, transport.calls.get());

        // A new cache that loads the same file must also use the cached answers.
        OsvCache reloaded = new OsvCache(dir.resolve("osv-cache.json"), 7);
        FakeTransport second = new FakeTransport(response);
        new OsvClient(second, reloaded).lookup(rustResult());
        assertEquals(0, second.calls.get());
    }

    @Test
    void anExpiredCacheEntryIsAskedAgain(@TempDir Path dir) {
        FakeTransport transport = new FakeTransport("{\"results\":[{},{}]}");
        OsvCache cache = new OsvCache(dir.resolve("c.json"), 0); // zero days means always expired
        OsvClient client = new OsvClient(transport, cache);
        client.lookup(rustResult());
        int first = transport.calls.get();
        client.lookup(rustResult());
        assertTrue(transport.calls.get() > first);
    }

    @Test
    void aFailedRequestPausesLaterRequests() {
        AtomicInteger calls = new AtomicInteger();
        OsvTransport failing =
                (url, body) -> {
                    calls.incrementAndGet();
                    throw new java.io.IOException("CW-outage");
                };
        OsvClient client = new OsvClient(failing, new OsvCache(null, 7));
        assertTrue(client.lookup(rustResult()).isEmpty());
        assertTrue(client.lookup(rustResult()).isEmpty());
        assertEquals(1, calls.get());
    }
}
