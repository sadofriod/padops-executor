# ipad-execd — the open-source server executor behind [PadOps](https://ashesborn.cloud/padops/)

`ipad-execd` is the Linux server-side executor of PadOps: you approve a script on
your iPad, the iPad signs the script hash with a Secure Enclave key, and this
binary on your server runs that script only after verifying the signature itself. It accepts a framed JSON-RPC protocol over standard input/output,
checks signed client approvals and policy, and starts commands inside the
available Linux sandbox. The iOS application is distributed separately and is
not part of this repository.

The iOS app is **PadOps** — available on the App Store: <https://apps.apple.com/app/id6839504863> (US$19.99).

This repository is the open-core server executor and protocol/policy support
code. It does not contain the iOS app, a network listener, or a service manager
unit. An operator is responsible for providing an authenticated transport
(for example, an SSH command channel), access control, lifecycle management,
updates, and monitoring.

## Threat model

The executor is designed to reduce the impact of a submitted command and to
make approval and execution activity inspectable. It assumes that the host
kernel, `ipad-execd` binary, its configuration and signing keys, and the
operator's transport are trusted. A compromised host, kernel, daemon, or
authorized client key is outside this boundary. The executor is not a general
container or VM boundary and does not make untrusted hosts safe to administer.

Commands are subject to configured policy and signed approval checks. On Linux,
the sandbox applies resource limits, drops privileges for child commands by
default when the daemon runs as root, installs a seccomp filter, and applies
Landlock filesystem/network restrictions when available. The process reports
the mechanisms it detects; operators should verify the effective level and
kernel configuration on their own machines. See [SECURITY.md](SECURITY.md) for
important limitations.

## Requirements and sandbox levels

The executor is intended for Linux. It can compile on macOS for development,
but its sandbox implementation marks spawned commands as **unsandboxed** there.
Do not treat a macOS run as an enforced sandbox.

| Level | Detected mechanisms | Meaning |
| --- | --- | --- |
| L1 | seccomp | The syscall filter is available and active. Filesystem isolation is not provided by Landlock. |
| L2 | seccomp + Landlock ABI 1 or newer | The filter and Landlock filesystem restrictions are available. |
| L3 | seccomp + Landlock ABI 1 or newer + unprivileged user namespaces | All three mechanisms are available. |

Level selection reports capabilities, not a claim that every optional policy
is enforceable. In particular, `network = "deny"` requires **Landlock ABI 4 or
newer**. It is rejected when the kernel cannot enforce that policy; it is not
silently downgraded. Check the `hello_ok` capability response and the daemon's
reported sandbox level after starting it. A Linux kernel with seccomp filter
support is required for L1 or above; Landlock must be enabled in the kernel for
L2/L3; user namespaces must be permitted for L3. Distribution/container policy
may disable these features even when the kernel supports them.

The default child policy denies network access, uses a read-only filesystem
view, allows only explicitly configured writable paths, and enforces a wall-clock
timeout and limits on process count, file size, and open file descriptors. The
daemon itself needs writable storage for its state, logs, sessions, and audit records.
Denials are enforced by the kernel; the executor does not attribute individual
denials, so `sandbox_denied` in `exec.exit` is currently an empty list.

## Install

Build on a Linux host or use the published Linux binary after verifying its
checksum (see [Build and verify a release](#build-and-verify-a-release)). The
installer reads the executable from standard input, initializes the config and
authorized-client files, and atomically installs a versioned binary under
`$HOME/.ipad-execd` by default. It does not install or start a system service
and does not open a network port.

```sh
sha256sum -c ipad-execd-x86_64-unknown-linux-musl.sha256
cat ipad-execd | sh installer/install.sh \
  --device-id '<device-id>' \
  --pubkey-b64 '<base64-encoded-client-public-key>'
```

Use the corresponding binary artifact for the server architecture. The
installer checks the ELF architecture and invokes `ipad-execd init` before
switching `bin/current`. Reinstalling preserves the existing `config.toml`
byte-for-byte and replaces `authorized_clients.toml`. Protect the home directory and
authorized-client configuration as credentials. The installer requires
`HOME` to exist; `--home` can select another directory inside `HOME`.

## First run

The installer creates `~/.ipad-execd/config.toml`,
`~/.ipad-execd/authorized_clients.toml`, `state/`, and `log/`. Review the
configuration and choose policy explicitly. Add only trusted writable paths
to `[sandbox].writable`. The client public key is registered by the installer;
restrict access to both generated files.

```toml
[sandbox]
network = "deny" # default when omitted
```

Workloads that need network access require an explicit `network = "allow"` in
this section. This setting applies to scheduled runs as well as live sessions.

The daemon uses stdio rather than listening on a socket. Run it under a
supervisor or as the remote command of an authenticated transport, using the
installed current link:

```sh
"$HOME/.ipad-execd/bin/current/ipad-execd" --stdio \
  --config "$HOME/.ipad-execd/config.toml"
```

The transport must preserve stdin/stdout for protocol frames and keep stderr
separate for diagnostics. Run `ipad-execd --help` for supported administrative
commands. To revoke configured client approvals, use:

```sh
ipad-execd revoke --config "$HOME/.ipad-execd/config.toml"
```

## Repair scheduled commands after an upgrade

Cron entries and systemd units use `bin/current/ipad-execd` so they follow
executor upgrades. After switching `bin/current`, the installer makes a
best-effort repair of enabled schedules created by older executors. To rerun
the repair and see its result:

```sh
"$HOME/.ipad-execd/bin/current/ipad-execd" schedule repair --home "$HOME/.ipad-execd"
```

`--home` defaults to `$HOME/.ipad-execd`. The command prints one JSON line
with `repaired` and `failed` counts and exits non-zero if any repair failed.

## Audit log and offline verification

The daemon appends events to `~/.ipad-execd/state/audit.jsonl`, one JSON object
per line. Each entry contains an increasing `seq`, the previous entry's SHA-256
hex digest in `prev`, its own digest in `hash`, and event payload fields such
as `event`, Unix timestamp `ts`, and effective user ID `uid`. Hashes are
computed over the previous hash followed by canonical JSON serialization of
the sorted payload fields (excluding `seq`, `prev`, and `hash`). The first
entry links to 64 zeroes. For example, the record shape is:

```json
{"event":"...","hash":"<sha256-hex>","prev":"<sha256-hex>","seq":1,"ts":1730000000,"uid":1000}
```

This is a tamper-evident chain, not a signed log: an attacker able to replace
the entire file can recompute it. Export or protect audit files independently
if stronger retention guarantees are needed. Treat event payloads as
potentially sensitive operational data.

Verify a copied log while offline with the same version of the executor:

```sh
ipad-execd audit verify --audit ./audit.jsonl
```

Success prints JSON with `ok: true`, record count, and the final chain hash and
returns status 0. A malformed or modified chain prints the first invalid line
and returns status 3. Empty logs are valid.

## Trace IDs

Every execution can carry an optional end-to-end `trace_id`: 32 lowercase
hexadecimal characters (`^[0-9a-f]{32}$`). `exec.start` may supply one; when the
field is omitted the daemon generates a fresh ID and returns the effective
value in `ExecStartResult.trace_id`. A malformed value is rejected with error
`-32024` and has no side effects. The first accepted use binds the trace to the
script's SHA-256 in `state/traces.jsonl`; reusing the same trace for a
different script is rejected with error `-32023` and an audit record with
`reason: "trace_conflict"`. Retrying the same script with the same trace is
allowed. The `trace_id` is recorded on approval, decision, execution and exit
audit entries, in the session `meta.json`, and in approval notifications. It
is not part of the signed approval digest.

`schedule.create` accepts the same optional `trace_id` and stores it as the
schedule's `origin_trace_id`; each scheduled firing generates its own fresh
trace recorded in the run record, the `schedule_run` audit entry and the
session metadata. `audit.list` accepts an optional `trace_id` filter. A
read-only timeline for one trace is available from the CLI:

```sh
ipad-execd trace show <trace_id> [--home DIR]
```

It prints JSON with `trace_id`, matching `audit` entries, `sessions` metadata
and `schedule_runs` records, and never modifies files or opens a network
connection. The protocol version remains 1; the new fields are optional with
defaults, and `hello_ok.capabilities.trace_id` advertises support to clients.

## iPad client protocol compatibility

The wire contract is defined by `ipad-proto`. The daemon currently accepts
protocol version **1** only. The client sends `hello` with `proto_min` and
`proto_max`; the daemon negotiates version 1 only when that range includes 1
and returns it in `hello_ok.proto`. Client and server software version strings
are separate from the negotiated protocol version. Keep the iPad client
compatible with protocol version 1; protocol changes must be coordinated with
client releases. The framed JSON-RPC stream includes control messages and
separate stdin/output frames for execution and attached sessions.

## Build and verify a release

Install stable Rust and the Linux musl target, then build from this workspace:

```sh
rustup target add x86_64-unknown-linux-musl
cargo test --workspace
cargo build --release --target x86_64-unknown-linux-musl
```

The release binary is
`target/x86_64-unknown-linux-musl/release/ipad-execd`. Rebuild on the matching
architecture/toolchain and compare its SHA-256 to the checksum published with
the release:

```sh
sha256sum target/x86_64-unknown-linux-musl/release/ipad-execd
sha256sum -c ipad-execd-x86_64-unknown-linux-musl.sha256
```

The checksum authenticates the downloaded bytes only when the checksum itself
comes from a trusted release channel. For independent verification, review the
tag/source, build environment, and release provenance as well.

## License

The source in this repository is licensed under Apache-2.0; see [LICENSE](LICENSE).
