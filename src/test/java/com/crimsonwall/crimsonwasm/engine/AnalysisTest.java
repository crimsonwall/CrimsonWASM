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
package com.crimsonwall.crimsonwasm.engine;

import static com.crimsonwall.crimsonwasm.engine.ModuleBuilder.buf;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.crimsonwall.crimsonwasm.analysis.Rule;
import com.crimsonwall.crimsonwasm.analysis.StringCategorizer.Category;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.Finding;
import com.crimsonwall.crimsonwasm.model.FindingCategory;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import com.crimsonwall.crimsonwasm.model.WasmString;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

/** Tests strings, rules, versions and toolchains. */
class AnalysisTest {

    private static final String CW = "CWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcwCWcw";

    private final WasmEngine engine = new WasmEngine();

    /** Gets a test value of a given length. */
    private static String cw(int length) {
        return CW.substring(0, length);
    }

    /** Analyses with default options. */
    private AnalysisResult analyze(byte[] data) {
        return engine.analyze(data, AnalysisOptions.defaults());
    }

    /** Analyses a module that holds one text. */
    private AnalysisResult text(String value) {
        return analyze(ModuleBuilder.withText(value));
    }

    /** Returns true when a rule has a finding. */
    private static boolean has(AnalysisResult r, String rule) {
        return r.findings().stream().anyMatch(f -> f.ruleId().equals(rule));
    }

    /** Each string offset points to its bytes. */
    @Test
    void readsStringsWithOffsets() {
        String ascii = "CW-ascii-value";
        String utf8 = "CW-utf8-é中";
        String wide = "CW-wide-value";
        byte[] segment =
                buf().b(0).raw(ascii.getBytes(StandardCharsets.UTF_8)).b(0)
                        .raw(utf8.getBytes(StandardCharsets.UTF_8)).b(0, 1)
                        .raw(wide.getBytes(StandardCharsets.UTF_16LE)).b(0, 0)
                        .raw("short".getBytes(StandardCharsets.UTF_8))
                        .bytes();
        byte[] data = new ModuleBuilder().data(segment).build();
        List<WasmString> strings = analyze(data).strings();
        assertEquals(3, strings.size(), strings.toString());
        for (WasmString s : strings) {
            var charset =
                    s.encoding().equals("utf16le")
                            ? StandardCharsets.UTF_16LE
                            : StandardCharsets.UTF_8;
            byte[] expected = s.value().getBytes(charset);
            for (int i = 0; i < expected.length; i++) {
                assertEquals(expected[i], data[(int) s.offset() + i]);
            }
        }
        assertEquals("ascii", strings.get(0).encoding());
        assertEquals("utf8", strings.get(1).encoding());
        assertEquals("utf16le", strings.get(2).encoding());
    }

    /** The code section needs the option. */
    @Test
    void searchesCodeOnlyOnRequest() {
        byte[] body = buf().raw("CW-in-code-section".getBytes(StandardCharsets.UTF_8)).b(0x0B).bytes();
        byte[] data = new ModuleBuilder().functions(body).build();
        assertTrue(analyze(data).strings().isEmpty());
        AnalysisResult r =
                engine.analyze(data, new AnalysisOptions(6, true, 100, 30_000, 1 << 20));
        assertEquals("code", r.strings().get(0).section());
    }

    /** The string limit does not stop the rules. */
    @Test
    void capsTheStringList() {
        byte[] segment = "CW-one-value\0CW-two-value\0AKIACWCWCWCWCWCWCWCW".getBytes();
        AnalysisResult r =
                engine.analyze(
                        new ModuleBuilder().data(segment).build(),
                        new AnalysisOptions(6, false, 1, 30_000, 1 << 20));
        assertEquals(1, r.strings().size());
        assertTrue(r.warnings().stream().anyMatch(w -> w.contains("not complete")));
        // The rules still see the strings after the limit.
        assertTrue(has(r, "aws-access-key"));
    }

    /** A long run gives overlapping parts and one finding. */
    @Test
    void splitsVeryLongRuns() {
        String run = "x".repeat(40_000) + " AKIACWCWCWCWCWCWCWCW";
        AnalysisResult r = text(run);
        assertTrue(r.strings().size() > 2);
        assertEquals(1, r.findings().stream().filter(f -> f.ruleId().equals("aws-access-key")).count());
    }

    /** Gives one match and one non-match for each rule. */
    static Stream<Arguments> secrets() {
        return Stream.of(
                Arguments.of("aws-access-key", "AKIACWCWCWCWCWCWCWCW", "AKIAcwcwcwcwcwcwcwcw"),
                Arguments.of("aws-secret-key", "aws_secret_access_key=" + cw(40), "aws_secret_access_key=CW-short"),
                Arguments.of("gcp-api-key", "AIza" + cw(35), "AIza" + cw(20)),
                Arguments.of("azure-client-secret", "CWc8Q~" + cw(34), "CWc8Q~" + cw(10)),
                Arguments.of("github-token", "ghp_" + cw(36), "ghp_" + cw(35)),
                Arguments.of("github-fine-grained", "github_pat_" + cw(82), "github_pat_" + cw(40)),
                Arguments.of("gitlab-token", "glpat-" + cw(20), "glpat-" + cw(8)),
                Arguments.of("slack-token", "xoxb-1234567890-" + cw(20), "xoxb-CW-none"),
                Arguments.of("slack-webhook", "https://hooks.slack.com/services/TCWCWCWCW/BCWCWCWCW/" + cw(24), "https://hooks.slack.com/services/CW"),
                Arguments.of("discord-token", "M" + cw(23) + "." + cw(6) + "." + cw(27), "M" + cw(10) + "." + cw(6)),
                Arguments.of("sendgrid-key", "SG." + cw(22) + "." + cw(43), "SG." + cw(5)),
                Arguments.of("twilio-key", "SK" + "0123456789abcdef".repeat(2), "SK" + cw(32)),
                Arguments.of("stripe-live-key", "sk_live_" + cw(24), "sk_live_CW"),
                Arguments.of("stripe-test-key", "rk_test_" + cw(24), "rk_test_CW"),
                Arguments.of("jwt", "eyJ" + cw(20) + ".eyJ" + cw(30) + "." + cw(30), "eyJ" + cw(20) + "." + cw(30)),
                Arguments.of("private-key", "-----BEGIN RSA PRIVATE KEY-----", "-----BEGIN PUBLIC KEY-----"),
                Arguments.of("database-url", "postgres://crimson:CW-pass-1234@db.crimsonwall.com/app", "postgres://db.crimsonwall.com/app"),
                Arguments.of("url-password", "https://crimson:CW-pass-1234@crimsonwall.com/x", "https://crimsonwall.com/a:b@c"),
                Arguments.of("connection-string", "Server=db.crimsonwall.com;User=crimson;Password=CW-pass-1234;", "Server=db.crimsonwall.com;Integrated Security=true"),
                Arguments.of("generic-secret", "client_secret=CWcwCWcwCWcwCWcw1234", "client_secret=CW"),
                Arguments.of("heroku-key", "heroku_key=01234567-89ab-cdef-0123-456789abcdef", "heroku_key=CW-none"));
    }

    /** A finding never holds the secret value. */
    @ParameterizedTest
    @MethodSource("secrets")
    void findsAndMasksSecrets(String rule, String positive, String negative) {
        // Rust strings touch, so text is added on both sides.
        AnalysisResult r = text("crimsonName" + positive + (rule.equals("url-password") ? "" : " tail"));
        assertTrue(has(r, rule), () -> r.findings().toString());
        assertFalse(has(text(negative), rule));
        Finding finding =
                r.findings().stream().filter(f -> f.ruleId().equals(rule)).findFirst().orElseThrow();
        assertEquals(FindingCategory.SECRET, finding.category());
        if (!rule.equals("private-key")) {
            assertTrue(finding.maskedEvidence().contains("****"), finding.maskedEvidence());
            String secret = secretPart(rule, positive);
            for (Finding f : r.findings()) {
                assertFalse(f.maskedEvidence().contains(secret), f.toString());
                assertFalse(f.detail().contains(secret), f.toString());
            }
        }
    }

    /** Gets the value that must stay hidden. */
    private static String secretPart(String rule, String positive) {
        return switch (rule) {
            case "database-url", "url-password", "connection-string" -> "CW-pass-1234";
            case "aws-secret-key", "generic-secret", "heroku-key" ->
                    positive.substring(positive.indexOf('=') + 1);
            default -> positive;
        };
    }

    /** A new rule needs a test. */
    @Test
    void everySecretRuleHasATest() {
        List<String> tested = secrets().map(a -> (String) a.get()[0]).toList();
        for (Rule rule : Rule.defaultSecretRules()) {
            if (rule.enabled()) {
                assertTrue(tested.contains(rule.id()), rule.id());
            }
        }
    }

    /** Noisy rules are off by default. */
    @Test
    void keepsPersonalDataRulesOff() {
        AnalysisResult r = text("crimson@crimsonwall.com 4111 1111 1111 1111 " + cw(40) + "9zQ1");
        assertTrue(r.findings().isEmpty(), r.findings().toString());
        List<Rule> user =
                Rule.fromJson(
                        "[{\"id\":\"crimson-rule\",\"pattern\":\"CW-[0-9]+\",\"severity\":\"HIGH\"},"
                                + "{\"id\":\"crimson-entropy\",\"pattern\":\"[A-Za-z0-9]{32,}\",\"entropy\":4.0}]");
        WasmEngine custom = new WasmEngine(user);
        String random = "aZ3kQ9pL2mX7vB4nC8rT1yU6wE5sD0fG";
        AnalysisResult found =
                custom.analyze(
                        ModuleBuilder.withText("CW-1234 " + random + " " + "a".repeat(40)),
                        AnalysisOptions.defaults());
        assertTrue(has(found, "crimson-rule"));
        assertEquals(1, found.findings().stream().filter(f -> f.ruleId().equals("crimson-entropy")).count());
    }

    /** Checks Base64 and UTF-16LE secrets. */
    @Test
    void findsSecretsInBase64AndWideText() {
        String key = "AKIACWCWCWCWCWCWCWCW";
        AnalysisResult r = text(Base64.getEncoder().encodeToString(("key=" + key).getBytes()));
        assertTrue(has(r, "aws-access-key"));
        assertTrue(r.findings().get(0).detail().contains("Base64"));
        byte[] wide = ("x=" + key).getBytes(StandardCharsets.UTF_16LE);
        byte[] data = new ModuleBuilder().data(wide).build();
        Finding f = analyze(data).findings().get(0);
        assertEquals('A', data[(int) f.offset()]);
        assertEquals(40, f.length());
    }

    /** A slow user rule stops at its limit. */
    @Test
    void boundsSlowRules() {
        WasmEngine slow =
                new WasmEngine(Rule.fromJson("[{\"id\":\"crimson-slow\",\"pattern\":\"(a|a)*(a*)*b\"}]"));
        byte[] data = ModuleBuilder.withText("a".repeat(5_000));
        assertTimeoutPreemptively(
                Duration.ofSeconds(20),
                () -> {
                    AnalysisResult r = slow.analyze(data, AnalysisOptions.defaults());
                    assertTrue(r.warnings().stream().anyMatch(w -> w.contains("limit")), r.warnings().toString());
                });
    }

    /** The built-in rules stay fast on repeated text. */
    @Test
    void boundsDefaultRulesOnHardText() {
        List<String> hard =
                List.of("a/".repeat(100_000), "a.".repeat(100_000), "eyJ".repeat(60_000), "://".repeat(60_000),
                        "password=".repeat(20_000), "/home/".repeat(30_000), "C:\\".repeat(60_000), "@".repeat(200_000));
        assertTimeoutPreemptively(
                Duration.ofSeconds(60),
                () -> {
                    for (String value : hard) {
                        text(value);
                    }
                });
    }

    /** Gives one match and one non-match for each rule. */
    static Stream<Arguments> debugRules() {
        return Stream.of(
                Arguments.of("user-path", "/home/crimson/project/src/lib.rs", "/home/ only"),
                Arguments.of("ci-path", "/__w/crimson/crimson/build.c", "https://crimsonwall.com/w/x"),
                Arguments.of("windows-path", "D:\\crimson\\src\\main.cpp", "ratio 3:\\ none"),
                Arguments.of("source-file", "crimson/src/parser.rs", "crimsonwall.com/index.css"),
                Arguments.of("panic-text", "thread panicked at crimson", "no panic here"),
                Arguments.of("log-text", "[DEBUG] crimson start", "[INFO] crimson start"),
                Arguments.of("localhost-url", "http://localhost:8080/crimson", "https://localhost.crimsonwall.com/"),
                Arguments.of("private-ip", "connect 192.168.10.20 now", "version 110.1.2.3 and 8.8.8.8"),
                Arguments.of("internal-host", "https://crimson-db.corp/api", "crimsonwall.com/corporate"),
                Arguments.of("local-url", "http://crimson-nas.local/x", "std::thread.local value"));
    }

    /** Checks each debug rule. */
    @ParameterizedTest
    @MethodSource("debugRules")
    void findsDebugText(String rule, String positive, String negative) {
        AnalysisResult r = text(positive);
        assertTrue(has(r, rule), () -> r.findings().toString());
        assertFalse(has(text(negative), rule), () -> text(negative).findings().toString());
    }

    /** Debug context hides secrets. */
    @Test
    void masksSecretsInDebugContext() {
        AnalysisResult r = text("panicked at AKIACWCWCWCWCWCWCWCW /home/crimson/AKIACWCWCWCWCWCWCWCW/a.rs");
        for (Finding f : r.findings()) {
            assertFalse(f.maskedEvidence().contains("AKIACWCWCWCWCWCWCWCW"), f.toString());
            assertFalse(f.detail().contains("AKIACWCWCWCWCWCWCWCW"), f.toString());
        }
    }

    /** A length limit must not show a part of a secret. */
    @Test
    void doesNotExposeACutSecret() {
        // The path rule stops after 200 characters, in the middle of the key.
        String key = "ghp_" + cw(36);
        AnalysisResult r = text("/home/crimson/" + "d".repeat(185) + "/" + key + " panicked at x");
        for (Finding f : r.findings()) {
            assertFalse(f.maskedEvidence().contains("ghp_CWcwC"), f.toString());
            assertFalse(f.detail().contains("ghp_CWcwC"), f.toString());
        }
        AnalysisResult pem = text("/home/crimson/a -----BEGIN PRIVATE KEY-----\\nCWbodyCWbody");
        for (Finding f : pem.findings()) {
            assertFalse(f.detail().contains("CWbody"), f.toString());
        }
    }

    /** Checks debug sections and links. */
    @Test
    void reportsDebugSections() {
        AnalysisResult r = analyze(ModuleBuilder.full());
        for (String rule : List.of("name-section", "dwarf-section", "source-map", "external-debug")) {
            assertTrue(has(r, rule), rule);
        }
        AnalysisResult plain = analyze(new ModuleBuilder().custom("crimson", new byte[] {1}).build());
        assertTrue(plain.findings().isEmpty());
    }

    /** Gets the version of one component. */
    private static VersionInfo version(AnalysisResult r, String component) {
        return r.versions().stream()
                .filter(v -> v.component().equals(component))
                .findFirst()
                .orElse(null);
    }

    /** Gives one text for each version source. */
    static Stream<Arguments> versionTexts() {
        return Stream.of(
                Arguments.of("OpenSSL 3.0.13 30 Jan 2024", "OpenSSL", "3.0.13"),
                Arguments.of("BoringSSL 1.1.0", "BoringSSL", "1.1.0"),
                Arguments.of("Mbed TLS 3.5.1", "Mbed TLS", "3.5.1"),
                Arguments.of("SQLite version 3.45.1", "SQLite", "3.45.1"),
                Arguments.of(" deflate 1.3.1 Copyright 1995-2024", "zlib", "1.3.1"),
                Arguments.of("libpng version 1.6.40", "libpng", "1.6.40"),
                Arguments.of("libjpeg-turbo version 3.0.1", "libjpeg-turbo", "3.0.1"),
                Arguments.of("libwebp-1.3.2", "libwebp", "1.3.2"),
                Arguments.of("FFmpeg version 6.1.1", "FFmpeg", "6.1.1"),
                Arguments.of("Lavc60.31.102", "libavcodec", "60.31.102"),
                Arguments.of("Lavf60.16.100", "libavformat", "60.16.100"),
                Arguments.of("FreeType 2.13.2", "FreeType", "2.13.2"),
                Arguments.of("libcurl/8.5.0", "curl", "8.5.0"),
                Arguments.of("expat_2.6.0", "Expat", "2.6.0"),
                Arguments.of("Lua 5.4.6", "Lua", "5.4.6"),
                Arguments.of("zstd v1.5.5", "zstd", "1.5.5"),
                Arguments.of("emscripten 3.1.50", "Emscripten", "3.1.50"),
                Arguments.of("/root/.cargo/registry/src/index.crates.io-6f17d22bba15001f/adler-1.0.2/src/lib.rs", "adler", "1.0.2"),
                Arguments.of("https://unpkg.com/@crimson/widget@2.1.0/dist", "@crimson/widget", "2.1.0"),
                Arguments.of("crimsonlib/4.5.6", "crimsonlib", "4.5.6"));
    }

    /** Checks each version source. */
    @ParameterizedTest
    @MethodSource("versionTexts")
    void findsVersions(String value, String component, String version) {
        VersionInfo v = version(text(value), component);
        assertEquals(version, v == null ? null : v.version(), () -> text(value).versions().toString());
        // The same text without the digits gives nothing.
        assertEquals(null, version(text(value.replaceAll("[0-9]", "x")), component));
    }

    /** Low confidence gives no finding. */
    @Test
    void usesConfidenceAndFindings() {
        AnalysisResult low = text("crimsonlib 4.5.6");
        assertEquals("low", version(low, "crimsonlib").confidence());
        assertTrue(low.findings().isEmpty());
        AnalysisResult high = text("OpenSSL 3.0.13");
        assertEquals("high", version(high, "OpenSSL").confidence());
        assertEquals(1, high.findings().stream().filter(f -> f.category() == FindingCategory.VERSION).count());
        assertEquals("3.45.1", version(text("sqlite3_open\u00003.45.1"), "SQLite").version());
        assertEquals(null, version(text("3.45.1\u0000crimson"), "SQLite"));
        assertEquals("1.69.0", version(analyze(ModuleBuilder.full()), "rustc").version());
    }

    /** Go data can be in two segments. */
    @Test
    void readsGoBuildInformationAcrossSegments() {
        byte[] header = buf().b(0xFF).raw(" Go buildinf:".getBytes()).b(8, 2).bytes();
        String modules = "0123456789abcdefpath\tcrimsonwall.com/app\ndep\tcrimsonwall.com/lib\tv1.2.3\th1:CW=\n0123456789abcdef";
        byte[] rest = buf().name("go1.22.1").name(modules).bytes();
        // The linker removes the zero run between the header and the text.
        byte[] data =
                new ModuleBuilder()
                        .section(
                                11,
                                buf().u(2)
                                        .u(0).b(0x41, 0x80, 0x08, 0x0B).u(header.length).raw(header)
                                        .u(0).b(0x41, 0xA0, 0x08, 0x0B).u(rest.length).raw(rest))
                        .build();
        AnalysisResult r = analyze(data);
        assertEquals("1.22.1", version(r, "Go").version(), r.versions().toString());
        assertEquals("v1.2.3", version(r, "crimsonwall.com/lib").version());
        assertEquals("Go", r.toolchain());
        AnalysisResult none = text(" Go buildinf: none");
        assertEquals(null, version(none, "Go"));
    }

    /** Checks the toolchain signs. */
    @Test
    void findsToolchains() {
        assertEquals("Emscripten", analyze(imports("env", "emscripten_resize_heap")).toolchain());
        assertEquals("Go", analyze(imports("gojs", "runtime.wasmExit")).toolchain());
        assertEquals("Rust", analyze(imports("wbg", "__wbindgen_throw")).toolchain());
        assertEquals("TinyGo", text("crimson tinygo runtime").toolchain());
        assertEquals("AssemblyScript", text("~lib/rt/itcms.ts").toolchain());
        assertEquals("unknown", text("CW-plain-text").toolchain());
    }

    /** Makes a module with one function import. */
    private static byte[] imports(String module, String name) {
        return new ModuleBuilder()
                .section(1, buf().u(1).b(0x60, 0, 0))
                .section(2, buf().u(1).name(module).name(name).b(0).u(0))
                .build();
    }

    /** Checks the string categories. */
    @Test
    void categorizesStrings() {
        assertTrue(engine.categorize("https://crimsonwall.com/api/v1").containsAll(List.of(Category.URL, Category.HOST, Category.API_ROUTE)));
        assertTrue(engine.categorize("SELECT name FROM crimson").contains(Category.SQL));
        assertTrue(engine.categorize("crimson@crimsonwall.com").contains(Category.EMAIL));
        assertTrue(engine.categorize("AKIACWCWCWCWCWCWCWCW").contains(Category.SECRET));
        assertTrue(engine.categorize("/usr/lib/crimson 10.0.0.1 1.2.3").containsAll(List.of(Category.FILE_PATH, Category.IP, Category.VERSION)));
        assertTrue(engine.categorize("plain words").isEmpty());
        assertTrue(new ArrayList<>(engine.categorize(null)).isEmpty());
    }
}
