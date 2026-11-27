# LocalSend MCP Server (`localsend-mcp-rust`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Language: Rust](https://img.shields.io/badge/Rust-1.88%2B-orange.svg)](https://www.rust-lang.org)
[![Protocol: LocalSend v2](https://img.shields.io/badge/LocalSend-v2-emerald.svg)](https://localsend.org)

A production-grade [Model Context Protocol (MCP)](https://modelcontextprotocol.io) server, written in Rust, that connects AI assistants (Claude Desktop, Cursor, Antigravity, any MCP client) to physical devices across your local Wi-Fi / LAN using the [LocalSend](https://localsend.org) v2 protocol.

Built on the official [`rmcp`](https://crates.io/crates/rmcp) SDK. Three concurrent subsystems share one Tokio runtime:

1. **MCP server** — stdio or Streamable HTTP transport
2. **UDP multicast discovery + HTTP registration** on `224.0.0.167:53317`
3. **Inbound LocalSend v2 receiver** (HTTPS with an ephemeral self-signed certificate, or plain HTTP)

---

## ⚡ Key Capabilities

* **Bidirectional local P2P sharing**
  * *Outbound (agent → device):* deliver generated artifacts, documents, images, and code straight to phones, tablets, and laptops.
  * *Inbound (device → agent):* receive photos, voice memos, and logs from your phone into the agent's download folder, with explicit approval per transfer by default.
* **Recursive folder transfer** — directories are walked and sent with normalized relative paths (`Folder/sub/file.mp4`), so destination devices recreate the full tree. Up to 1000 files per transfer, 4 concurrent uploads, live progress notifications.
* **Direct text push** — send code snippets or notes as a LocalSend `text/plain` transfer (with preview) without writing temporary files.
* **LAN auto-discovery** — UDP multicast announce/listen plus an optional HTTP `/register` subnet sweep for networks that block multicast.
* **Desktop app co-existence** — the receiver port is advertised inside `DeviceInfo.port`, so `--port 53318` lets this server coexist with the official LocalSend desktop app on `53317`. Multicast always uses the fixed `53317` group.
* **In-process TLS** — an ephemeral self-signed X.509 certificate is generated at every start with `rcgen` (SHA-256 DER fingerprint). No `openssl` binary required.
* **Hardened inbound receiver** — path sanitization, symlink-escape checks, per-file SHA-256 verification, size caps, and constant-time PIN/token comparison (see [Security](#-security--privacy)).

---

## 🛠️ MCP Tools Exposed

| Tool | Parameters | Description |
| :--- | :--- | :--- |
| `discover_devices` | `timeout_ms` (opt, default 2000, 200–30000), `subnet_scan` (opt) | Scan for nearby LocalSend peers via UDP multicast; `subnet_scan: true` additionally sweeps the local /24 with HTTP `/register` probes. |
| `list_devices` | none | List peers already cached in memory without running a new scan. |
| `send_files` | `target` (req), `file_paths` (req), `pin` (opt) | Send files or directories to a peer. Targets are resolved by alias, fingerprint, or direct `ip`/`ip:port`. |
| `send_text` | `target` (req), `text` (req), `pin` (opt) | Send a UTF-8 text snippet as a `text/plain` transfer. |
| `get_pending_transfers` | none | List inbound transfers awaiting approval (needed when `auto_accept` is false). |
| `respond_transfer` | `session_id` (req), `accept` (req), `selected_file_ids` (opt) | Accept or reject a pending transfer; optionally accept only a subset of files. |
| `get_config` | none | Return the runtime configuration, identity fingerprint, local addresses, and session counters. |
| `update_config` | `alias` (opt), `download_dir` (opt), `auto_accept` (opt), `pin` (opt) | Update and atomically persist runtime config, then re-announce. Port/protocol changes require a restart. |

Operational failures (peer unreachable, wrong PIN, rejected transfer, upload error) are returned as structured tool errors — the session stays healthy and the agent can react.

---

## 🚀 Build & Install

Requires Rust **1.88+** (`rustup update stable`).

```sh
cargo build --release
# Binary: target/release/localsend-mcp
```

Run `localsend-mcp --help` for the full flag list.

---

## ⚙️ CLI Flags & Configuration

### Flags

| Flag | Env | Default | Description |
| :--- | :--- | :--- | :--- |
| `--alias <NAME>` | `LOCALSEND_ALIAS` | `LocalSend MCP` | Name announced to nearby devices. |
| `--port <PORT>` | `LOCALSEND_PORT` | `53317` | Port for the inbound receiver (advertised to peers). Multicast always uses `53317`. |
| `--protocol <https\|http>` | `LOCALSEND_PROTOCOL` | `https` | Inbound receiver transport. `https` uses an ephemeral self-signed certificate. |
| `--download-dir <DIR>` | `LOCALSEND_DOWNLOAD_DIR` | `~/Downloads/LocalSendMCP` | Directory for incoming files. |
| `--auto-accept` | `LOCALSEND_AUTO_ACCEPT` | off | Accept incoming transfers without approval. |
| `--no-auto-accept` | — | — | Force auto-accept off, overriding the config file. |
| `--pin <PIN>` | `LOCALSEND_PIN` | none | PIN (4–16 digits) required for incoming transfers. |
| `--no-pin` | — | — | Clear the configured PIN. |
| `--transport <stdio\|http>` | — | `stdio` | MCP transport. `http` serves Streamable HTTP at `/mcp`. |
| `--bind <ADDR>` | — | `127.0.0.1:8080` | Bind address for `--transport http`. |
| `--no-discovery` | — | — | Disable the UDP multicast discovery engine. |
| `--no-receiver` | — | — | Disable the inbound LocalSend receiver. |
| `--config <PATH>` | — | platform path | Config file location (see below). |

### Config file

Precedence: **built-in defaults → config file → CLI flags**. The config lives at:

* macOS: `~/Library/Application Support/localsend-mcp/config.json`
* Linux: `~/.config/localsend-mcp/config.json`
* Windows: `%APPDATA%\localsend-mcp\config.json`

```json
{
  "alias": "LocalSend MCP",
  "port": 53317,
  "protocol": "https",
  "download_dir": "~/Downloads/LocalSendMCP",
  "auto_accept": false,
  "pin": null,
  "device_model": "Rust MCP",
  "device_type": "headless",
  "announce_interval_secs": 30
}
```

`update_config` persists changes atomically (tmp file + rename). `port` and `protocol` are intentionally not runtime-editable — restart to change them.

---

## 🔌 MCP Client Configuration

### Claude Desktop / Cursor / any stdio client

```json
{
  "mcpServers": {
    "localsend": {
      "command": "/absolute/path/to/localsend-mcp/target/release/localsend-mcp",
      "args": ["--port", "53318"]
    }
  }
}
```

### Streamable HTTP transport

```sh
localsend-mcp --transport http --bind 127.0.0.1:8080
```

Then point your MCP client at [http://127.0.0.1:8080/mcp](http://127.0.0.1:8080/mcp).

---

## 🧪 Usage Examples

### 1. Discover devices on the LAN

```json
{ "name": "discover_devices", "arguments": { "timeout_ms": 3000 } }
```

Multicast blocked (e.g. some Wi-Fi APs)? Add `"subnetScan": true`.

### 2. Send a report to your phone

```json
{
  "name": "send_files",
  "arguments": {
    "target": "Pixel",
    "file_paths": ["/home/me/report.pdf"]
  }
}
```

Directories are sent recursively with the folder structure preserved. If the receiver requires a PIN, add `"pin": "1234"`.

### 3. Push a snippet to a device

```json
{
  "name": "send_text",
  "arguments": {
    "target": "192.168.1.20",
    "text": "cargo build --release"
  }
}
```

### 4. Approve an inbound transfer

With `auto_accept` off (the default), files sent *to* this server wait for approval:

```json
{ "name": "get_pending_transfers", "arguments": {} }
```

```json
{
  "name": "respond_transfer",
  "arguments": { "session_id": "<from get_pending_transfers>", "accept": true }
}
```

Pending transfers expire after **60 seconds** if not answered — check `get_pending_transfers` promptly. Accepted files land in `download_dir` after SHA-256 verification.

---

## 🔒 Security & Privacy

* **100% local** — no cloud, relays, or telemetry; all traffic stays on your subnet.
* **Path traversal defenses** (CVE-2025-27142 patterns): inbound file names are sanitized to relative paths, resolved inside `download_dir`, and rejected if they escape via symlinks. Name collisions are avoided automatically.
* **Integrity** — every inbound file is streamed through SHA-256 and compared against the declared checksum; size mismatches abort the transfer. Outbound files are pre-hashed and declared to the receiver.
* **PIN & tokens** — PINs and upload tokens are compared in constant time. Inbound sessions are bound to the requester's IP; upload endpoints reject foreign sources.
* **Approval by default** — `auto_accept` is off; every inbound transfer needs an explicit `respond_transfer`.
* **Ephemeral identity** — the TLS certificate is regenerated each start (matching LocalSend apps); fingerprints change accordingly.

---

## 🗺️ Architecture

```
┌────────────────────────── one Tokio runtime ──────────────────────────┐
│                                                                       │
│  MCP server (rmcp)          Discovery                Receiver         │
│  ├─ stdio (JSON-RPC)        ├─ UDP multicast         ├─ /info         │
│  ├─ Streamable HTTP /mcp    │   224.0.0.167:53317    ├─ /register     │
│  └─ 8 tools + progress      ├─ periodic announce     ├─ /prepare-upload│
│                             └─ optional /24 sweep    ├─ /upload        │
│                                                      └─ /cancel        │
└───────────────────────────────────────────────────────────────────────┘
```

Source layout: `src/main.rs` (CLI + wiring), `src/config.rs`, `src/crypto.rs`, `src/security.rs`, `src/state.rs`, `src/protocol/` (types, client, discovery, server), `src/mcp/` (handler, params).

---

## 🧰 Development

```sh
cargo check
cargo clippy --all-targets
cargo test          # unit tests: protocol serde, path security, config, crypto
```



---

## 📄 License

MIT © Leo Voon
