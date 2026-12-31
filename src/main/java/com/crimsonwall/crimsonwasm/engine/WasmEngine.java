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

import com.crimsonwall.crimsonwasm.analysis.Analyzer;
import com.crimsonwall.crimsonwasm.analysis.DerivedText;
import com.crimsonwall.crimsonwasm.analysis.Rule;
import com.crimsonwall.crimsonwasm.analysis.StringCategorizer;
import com.crimsonwall.crimsonwasm.dotnet.DotNetReader;
import com.crimsonwall.crimsonwasm.dotnet.WebcilImage;
import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.ModuleKind;
import com.crimsonwall.crimsonwasm.model.WasmFunction;
import com.crimsonwall.crimsonwasm.parser.Deadline;
import com.crimsonwall.crimsonwasm.parser.WasmModule;
import com.crimsonwall.crimsonwasm.parser.WasmParser;
import com.crimsonwall.crimsonwasm.wat.WatPrinter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.List;
import java.util.Set;
import java.util.function.IntFunction;

/**
 * The analysis engine. It has no ZAP code, so it is testable on its own. The methods never throw
 * for bad input; they return a partial result with a warning.
 *
 * <p>This facade is the only contract between the engine packages (parser, wat, dotnet, analysis)
 * and the ZAP packages (capture, store, ui, api, scan, alert, integration). Do not change the
 * method signatures. The ZAP packages call them.
 */
public final class WasmEngine {

    /** The WebAssembly magic bytes: 00 61 73 6D. */
    private static final byte[] WASM_MAGIC = {0x00, 0x61, 0x73, 0x6D};

    /**
     * Returns true when the data starts with the WebAssembly magic bytes.
     *
     * @param data the bytes to check
     * @return true for a WebAssembly module
     */
    public static boolean looksLikeWasm(byte[] data) {
        if (data == null || data.length < 8) {
            return false;
        }
        for (int i = 0; i < WASM_MAGIC.length; i++) {
            if (data[i] != WASM_MAGIC[i]) {
                return false;
            }
        }
        return true;
    }

    /**
     * Returns true when the data starts with the DOS header magic MZ. This is a quick check only.
     * The engine confirms a .NET assembly later.
     *
     * @param data the bytes to check
     * @return true for a possible PE or .NET file
     */
    public static boolean looksLikeDotNet(byte[] data) {
        return data != null && data.length > 64 && data[0] == (byte) 0x4D && data[1] == (byte) 0x5A;
    }

    /**
     * Returns the lower-case hex SHA-256 of the data.
     *
     * @param data the bytes
     * @return the hex digest
     */
    public static String sha256(byte[] data) {
        try {
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(data);
            StringBuilder sb = new StringBuilder(digest.length * 2);
            for (byte b : digest) {
                sb.append(Character.forDigit((b >> 4) & 0xF, 16));
                sb.append(Character.forDigit(b & 0xF, 16));
            }
            return sb.toString();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 is required by the JVM", e);
        }
    }

    private static final int MAX_WAT_CHARS = 8_000_000;
    private static final int MAX_MODULE_WAT_CHARS = 32_000_000;

    private final List<Rule> secretRules;

    /** Makes an engine with the built-in secret rules. */
    public WasmEngine() {
        this(Rule.defaultSecretRules());
    }

    /**
     * Makes an engine with a set of secret rules. Use this for user rules.
     *
     * @param secretRules the rules
     */
    public WasmEngine(List<Rule> secretRules) {
        this.secretRules = List.copyOf(secretRules);
    }

    /**
     * Analyses one module. Never throws for bad input.
     *
     * @param data the module bytes
     * @param options the analysis settings
     * @return the analysis result, never null
     */
    public AnalysisResult analyze(byte[] data, AnalysisOptions options) {
        return analyze(data, options, secretRules, List.of());
    }

    /**
     * Analyses one module with the current rules of the user. Never throws for bad input.
     *
     * @param data the module bytes
     * @param options the analysis settings
     * @param rules the built-in secret rules, with the user choice of enabled rules
     * @param maskOnly the user rules, which only hide text in the evidence
     * @return the analysis result, never null
     */
    public AnalysisResult analyze(
            byte[] data, AnalysisOptions options, List<Rule> rules, List<Rule> maskOnly) {
        byte[] safe = data == null ? new byte[0] : data;
        AnalysisOptions settings = options == null ? AnalysisOptions.defaults() : options;
        String sha256 = sha256(safe);
        Analyzer analyzer = new Analyzer(safe, settings, rules, maskOnly);
        ModuleKind kind =
                looksLikeWasm(safe)
                        ? ModuleKind.WASM
                        : looksLikeDotNet(safe) ? ModuleKind.DOTNET_PE : ModuleKind.UNKNOWN;
        if (safe.length > settings.maxModuleBytes()) {
            return analyzer.empty(
                    sha256, kind, true, new ArrayList<>(List.of("module is larger than the limit")));
        }
        try {
            return analyzer.run(sha256);
        } catch (RuntimeException | StackOverflowError e) {
            return analyzer.empty(
                    sha256,
                    kind,
                    true,
                    new ArrayList<>(List.of("analysis failed: " + e.getClass().getSimpleName())));
        }
    }

    /** Starts the default time budget. */
    private static Deadline defaultDeadline() {
        return new Deadline(AnalysisOptions.defaults().timeBudgetMillis());
    }

    /**
     * Returns the WAT text of one function, or a short note when the function cannot be decoded.
     * The index includes imported functions.
     *
     * @param data the module bytes
     * @param functionIndex the function index
     * @return the WAT text
     */
    public String functionWat(byte[] data, int functionIndex) {
        return functionPrinter(data).apply(functionIndex);
    }

    /**
     * Parses a module one time and returns a printer for its functions. Use this to print many
     * functions. Each call of the printer has its own time budget.
     *
     * @param data the module bytes
     * @return a function from a function index to its WAT text
     */
    public IntFunction<String> functionPrinter(byte[] data) {
        if (!looksLikeWasm(data)) {
            return index -> ";; not a WebAssembly module\n";
        }
        WasmModule module;
        String note;
        try {
            module = WasmParser.parse(data, defaultDeadline());
            note =
                    WebcilImage.isWebcil(data, module)
                            ? ";; This is a .NET Webcil wrapper. The .NET code is in the data.\n"
                            : "";
        } catch (RuntimeException | StackOverflowError e) {
            String failed = ";; cannot show this function: " + e.getClass().getSimpleName() + "\n";
            return index -> failed;
        }
        return index -> {
            try {
                WatPrinter printer =
                        new WatPrinter(data, module, defaultDeadline(), MAX_WAT_CHARS);
                return note + printer.function(index);
            } catch (RuntimeException | StackOverflowError e) {
                return ";; cannot show this function: " + e.getClass().getSimpleName() + "\n";
            }
        };
    }

    /**
     * Returns the WAT text of the full module. Run this in the background.
     *
     * @param data the module bytes
     * @return the WAT text, cut at a size limit
     */
    public String moduleWat(byte[] data) {
        if (!looksLikeWasm(data)) {
            return ";; not a WebAssembly module\n";
        }
        try {
            Deadline deadline = defaultDeadline();
            WasmModule module = WasmParser.parse(data, deadline);
            return new WatPrinter(data, module, deadline, MAX_MODULE_WAT_CHARS).module();
        } catch (RuntimeException | StackOverflowError e) {
            return ";; cannot show this module: " + e.getClass().getSimpleName() + "\n";
        }
    }

    /**
     * Lists the functions that have a body. Imported functions are in the imports list.
     *
     * @param data the module bytes
     * @return the functions, can be empty
     */
    public List<WasmFunction> functions(byte[] data) {
        List<WasmFunction> list = new ArrayList<>();
        if (!looksLikeWasm(data)) {
            return list;
        }
        WasmModule module;
        try {
            module = WasmParser.parse(data, defaultDeadline());
        } catch (RuntimeException | StackOverflowError e) {
            return list;
        }
        for (int i = 0; i < module.bodies.size(); i++) {
            int index = module.importedFunctions + i;
            WasmModule.Body body = module.bodies.get(i);
            WasmModule.FuncType type = module.typeOfFunction(index);
            list.add(
                    new WasmFunction(
                            index,
                            module.functionName(index),
                            type == null ? "" : type.signature(),
                            body.offset(),
                            body.size()));
        }
        return list;
    }

    /**
     * Copies the .NET payload of a Webcil module.
     *
     * @param data the module bytes
     * @return the payload, or null when the module is not Webcil
     */
    public byte[] webcilPayload(byte[] data) {
        if (!looksLikeWasm(data)) {
            return null;
        }
        try {
            return DotNetReader.webcilPayload(data, WasmParser.parse(data, defaultDeadline()));
        } catch (RuntimeException | StackOverflowError e) {
            return null;
        }
    }

    /**
     * Gets the filter categories of one string.
     *
     * @param value the string
     * @return the categories
     */
    public Set<StringCategorizer.Category> categorize(String value) {
        return StringCategorizer.categorize(value, secretRules);
    }

    /**
     * Builds the derived text document for the stock passive scan rules. The text holds the
     * metadata and the strings, cut to maxChars. It holds full secret values.
     *
     * @param result the analysis result
     * @param maxChars the maximum length
     * @return the text, never null
     */
    public String buildDerivedText(AnalysisResult result, int maxChars) {
        return result == null ? "" : DerivedText.build(result, maxChars);
    }
}
