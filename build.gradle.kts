import org.zaproxy.gradle.addon.AddOnStatus

plugins {
    id("java-library")
    alias(libs.plugins.spotless)
    alias(libs.plugins.zaproxy.addon)
    alias(libs.plugins.zaproxy.common)
}

description = "Finds and analyses WebAssembly and .NET client binaries in ZAP traffic: detection, metadata, strings, secrets, versions, debug data, WAT view and an inventory."

zapAddOn {
    addOnName.set("Crimson Wasm")
    addOnStatus.set(AddOnStatus.ALPHA)

    manifest {
        zapVersion.set("2.17.0")
        author.set("Renico Koen / CrimsonWall")
        url.set("https://github.com/crimsonwall/CrimsonWASM")
        extensions {
            register("com.crimsonwall.crimsonwasm.ExtensionCrimsonWasm")
        }
        pscanrules {
            register("com.crimsonwall.crimsonwasm.scan.WasmPassiveScanRule")
        }
    }
}

repositories {
    mavenCentral()
}

group = "org.zaproxy.addon"

configure<JavaPluginExtension> {
    sourceCompatibility = JavaVersion.VERSION_17
    targetCompatibility = JavaVersion.VERSION_17
}

dependencies {
    compileOnly("org.zaproxy:zap:2.17.0")
    compileOnly("biz.aQute.bnd:biz.aQute.bnd.annotation:7.2.3")
    compileOnly("com.google.code.findbugs:findbugs-annotations:3.0.1")

    testImplementation("org.zaproxy:zap:2.17.0")
    testImplementation("org.junit.jupiter:junit-jupiter:5.10.2")
    // The tests compare the instruction decoder with this library.
    testImplementation("run.endive:wasm:1.3.1")
    testRuntimeOnly("org.junit.platform:junit-platform-launcher:1.10.2")
}

tasks.test {
    useJUnitPlatform()
}

spotless {
    java {
        clearSteps()
        licenseHeader(
            """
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
            """.trimIndent(),
        )
        target("src/**/*.java")
    }
}
