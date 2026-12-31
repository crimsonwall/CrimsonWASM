# Crimson Wasm

A [ZAP](https://www.zaproxy.org/) add-on that finds and analyses WebAssembly and .NET client
binaries in proxied traffic.

## Why

Web applications ship more logic as WebAssembly and as Blazor WebAssembly. ZAP shows these modules
as opaque binary bodies, and it does not store a body larger than 16 MB. A tester then cannot see
what the module contains or where it was served.

Crimson Wasm captures each module from the proxy, including modules larger than the history limit,
and analyses it. It shows the metadata, strings, secrets, versions and debug data, decodes
functions to WebAssembly text, reads .NET assembly metadata, and keeps an inventory of every
module and where it was seen. The decoded content is available to other add-ons and to the ZAP API.

## Features

- **Detection**: identifies a module by its magic bytes, not only the content type. Reads
  WebAssembly, Blazor Webcil `.wasm`, and older .NET `.dll` files.
- **Capture**: records modules the ZAP history cannot store, from the proxy, the sender and a
  history scan. Removes duplicates by SHA-256.
- **Metadata**: size, SHA-256, sections, imports, exports, memory and table limits, custom
  sections and the toolchain.
- **Strings and secrets**: extracts ASCII, UTF-8 and UTF-16 strings; scans them with built-in and
  user secret rules; masks the evidence. Some built-in rules are off by default. Turn them on in
  the options. A built-in rule that you turn off gives no finding, but it still masks text.
  Each secret value that the add-on finds in a module is hidden at every place where it shows.
  The hex view, the module download and export, and the **reveal** options show the raw bytes or
  values. The derived history record for the ZAP passive scan rules also holds the full values.
- **Versions**: reads the `producers` section, Cargo paths, Go build information and known library
  signatures.
- **Known vulnerabilities**: checks Rust, Go and npm component versions against
  [OSV](https://osv.dev). It is off by default. Turn it on in **Tools > Options > Crimson Wasm**.
  It sends package names and versions to `api.osv.dev`, through the ZAP network options. It sends
  only packages that are known to be public: crates from the crates.io registry, npm packages from
  a public list or a public CDN path, and Go modules with a public prefix. You can add a deny list
  of name prefixes. It does not check .NET assemblies, because an assembly version is not a
  package version. Answers are cached.
- **Debug data**: reports the `name` section, DWARF sections, source map and debug-file links,
  build paths, user names in paths and internal hosts.
- **WAT view**: decodes one function at a time to WebAssembly text.
- **.NET**: reads the assembly name, version, references and user strings from a Webcil or PE file.
- **Inventory**: a work panel, a virtual hex view, alerts, history tags, an event-bus publisher,
  a search integration and a ZAP API.

## Installation

Download the `.zap` file from the [releases page](https://github.com/crimsonwall/CrimsonWASM/releases)
and load it in ZAP via **File > Load Add-on File...** (or **Tools > Manage Add-ons**, then
**Load Add-on from File**).

## Building from source

Requirements: Java 17 or later, Gradle (the wrapper is included).

```bash
./gradlew build
```

The add-on is written to `build/zapAddOn/bin/`.

## License

Apache License 2.0. See [`LICENSE`](LICENSE).

## Author

Renico Koen / [Crimson Wall](https://crimsonwall.com)
