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

import com.crimsonwall.crimsonwasm.model.AnalysisResult;
import com.crimsonwall.crimsonwasm.model.DotNetInfo;
import com.crimsonwall.crimsonwasm.model.VersionInfo;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Pattern;

/** Maps detected versions to OSV components. It only keeps versions with a known ecosystem. */
public final class OsvEcosystem {

    /** The largest number of components checked for one module. */
    public static final int MAX_COMPONENTS = 200;

    private static final Pattern VERSION =
            Pattern.compile("v?\\d+(?:\\.\\d+){1,3}(?:[-+][A-Za-z0-9.]+)?");

    private OsvEcosystem() {}

    /**
     * Returns the components to check for one module. It removes duplicates and low-confidence
     * matches. It keeps at most {@link #MAX_COMPONENTS} components.
     *
     * @param result the analysis result
     * @return the components, never null
     */
    public static List<Component> components(AnalysisResult result) {
        Map<String, Component> out = new LinkedHashMap<>();
        if (result != null) {
            for (VersionInfo v : result.versions()) {
                String eco = ecosystem(v);
                if (eco == null || !isVersion(v.version())) {
                    continue;
                }
                Component c = new Component(v.component(), eco, clean(v.version()), v.offset());
                out.putIfAbsent(c.key(), c);
            }
            addDotNet(result.dotNet(), out);
        }
        List<Component> list = new ArrayList<>(out.values());
        return list.size() > MAX_COMPONENTS ? list.subList(0, MAX_COMPONENTS) : list;
    }

    /** Adds the .NET assembly and its references as NuGet components. */
    private static void addDotNet(DotNetInfo net, Map<String, Component> out) {
        if (net == null || !net.valid()) {
            return;
        }
        if (isName(net.assemblyName()) && isVersion(net.assemblyVersion())) {
            Component c =
                    new Component(net.assemblyName(), "NuGet", clean(net.assemblyVersion()), -1);
            out.putIfAbsent(c.key(), c);
        }
        for (String reference : net.references()) {
            int space = reference.lastIndexOf(' '); // split name and version
            if (space <= 0) {
                continue;
            }
            String name = reference.substring(0, space).trim();
            String version = reference.substring(space + 1).trim();
            if (isName(name) && isVersion(version)) {
                Component c = new Component(name, "NuGet", clean(version), -1);
                out.putIfAbsent(c.key(), c);
            }
        }
    }

    /** Returns the OSV ecosystem for a version source, or null when it is not known. */
    private static String ecosystem(VersionInfo v) {
        String source = v.source() == null ? "" : v.source();
        switch (source) {
            case "cargo path":
            case "registry":
            case "deps":
                return "crates.io";
            case "package path":
                return "npm";
            case "go build info":
                // The Go toolchain version itself is not a library.
                return "Go".equals(v.component()) ? null : "Go";
            default:
                return null;
        }
    }

    /** Returns true when the text looks like a version number. */
    static boolean isVersion(String text) {
        return text != null && VERSION.matcher(text.trim()).matches();
    }

    /** Returns true when the text is a usable component name. */
    private static boolean isName(String text) {
        return text != null && !text.isBlank() && text.length() <= 200;
    }

    /** Removes a leading v and the build metadata that OSV does not use. */
    private static String clean(String version) {
        String v = version.trim();
        if (v.startsWith("v") && v.length() > 1 && Character.isDigit(v.charAt(1))) {
            v = v.substring(1);
        }
        return v;
    }
}
