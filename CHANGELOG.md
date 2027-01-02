# Changelog

All notable changes to CrimsonWasm are documented in this file.

## [Unreleased]

### Fixed

- Grey buttons have the colours of the panel also with the ZAP look (FlatLaf). They were white.
- The tab with the keyboard focus is readable in the dark theme with the ZAP look (FlatLaf).
- Modules and findings that you add after "Snapshot session" are saved.

### Added

- MCP tools for AI clients. They load only when the ZAP MCP add-on is installed. Results are redacted.

## [0.1.3] - 2026-12-31

### Changed

- The add-on display name now reads "Crimson Wasm" (a space after "Crimson") everywhere it is shown: menus, tabs, dialogs, help and the options title.

### Security
- The add-on now collects every secret value in a module. It hides each copy of a value in tabs,
  exports, search results, the API and alerts, also after the finding limit.
- The body of every private key is now hidden, also for a second key and when the key rule is off.
- Base64 text that holds a secret is now hidden after the finding limit.
- Section, import, export, assembly and toolchain text is now masked too.
- Masked views and exports now hide the full body of a private key, and secrets after the finding
  limit. Every secret rule now runs on every shown text, also a rule that you turned off.
- A custom section name can no longer make the Strings tab load a remote address.
- A module with repeated sections or very large lists can no longer use all the ZAP memory.
- Encodings other than gzip and deflate are not decoded, because they have no size limit.

### Changed
- A private key header without key data no longer hides the text after it.
- At 2,000 locations, a new URL takes the place of an older URL with the same host and path.
- The vulnerability lookup sends public packages only: crates.io crates, npm packages from a public
  list or a public CDN path, and Go modules with a public prefix. You can add a deny list.
- The vulnerability lookup no longer checks .NET assemblies. An assembly version is not a package
  version, so it gave false High alerts.
- The lookup now uses the ZAP proxy and SOCKS options.

### Added
- You can turn on the built-in secret rules that are off by default.
- You can cancel a running export.

### Fixed
- The options page fits the options window. The **Module folder** field and long labels are no longer cut.
- The work tab and the **Open in CrimsonWasm** menu item have an icon.
- Large texts mask much faster. Old filter and view jobs stop when you change the selection.
- A new URL or host is recorded and gets its alert after the location limit.
- A second export no longer removes the cancel of the first export.
- A search that reaches its time limit no longer reports "no match" for a module.
- A full queue now lists a compressed module that has no module file name.
- The Strings and Overview tabs and "Export all WAT" no longer block the panel.
- A session change during an analysis no longer writes old results into the new session.
- A response that is not an OSV answer is no longer cached as "no vulnerability".
- A module keeps at most 50 locations for each URL. Database writes use transactions.
- A new analysis of a failed module keeps its warnings and vulnerability findings.
- Moving the module folder, the hex search and large function views no longer block the UI.
- A search has a time limit. A full queue no longer lists other binary data as modules.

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
