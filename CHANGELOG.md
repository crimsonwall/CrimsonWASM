# Changelog

All notable changes to CrimsonWasm are documented in this file.

## [0.1.2] - 2026-12-30

### Changed
- The known-vulnerability lookup is now off by default. Turn it on in the options. A choice that
  you saved earlier stays.

## [0.1.1] - 2026-12-30

### Added
- Known-vulnerability lookup against api.osv.dev for Rust, Go, npm and NuGet components. New alert
  60700-8. The lookup is on by default and you can turn it off in the options.
- Answers are cached on disk (7 days by default), including clean answers. After a failed request
  the add-on sends no new request for 5 minutes.

## [0.1.0] - 2026-12-30

### Added
- First release. Finds and analyses WebAssembly and .NET client binaries in ZAP traffic.
- Capture from the proxy, the sender and a history scan, including modules larger than the ZAP
  history limit. Duplicates removed by SHA-256.
- Metadata, strings, secrets, versions, debug data, a WebAssembly text (WAT) view, and .NET
  assembly metadata from Webcil and PE files.
- Inventory with a work panel, a virtual hex view, alerts (plugin id 60700), history tags, an
  event-bus publisher, a search integration and a ZAP API.
