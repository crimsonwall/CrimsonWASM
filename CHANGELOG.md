# Changelog

All notable changes to CrimsonWasm are documented in this file.

## [0.1.0] - 2026-12-30

### Added
- First release. Finds and analyses WebAssembly and .NET client binaries in ZAP traffic.
- Capture from the proxy, the sender and a history scan, including modules larger than the ZAP
  history limit. Duplicates removed by SHA-256.
- Metadata, strings, secrets, versions, debug data, a WebAssembly text (WAT) view, and .NET
  assembly metadata from Webcil and PE files.
- Inventory with a work panel, a virtual hex view, alerts (plugin id 60700), history tags, an
  event-bus publisher, a search integration and a ZAP API.
