<div align="center">

# 💎 Fabrial

### The Sovereign AI Agent Security Fabric
**Give autonomous coding agents the freedom to build without giving them the keys to your kingdom.**

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](https://opensource.org/licenses/Apache-2.0)
[![SLSA 2](https://slsa.dev/images/gh-badge-level2.svg)](https://slsa.dev)
[![Go Version](https://img.shields.io/badge/go-1.27%2B-00ADD8.svg?logo=go)](https://golang.org)
[![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey.svg)](https://github.com/bonjoski/fabrial)
[![Zero-SaaS](https://img.shields.io/badge/SaaS-Zero%20(100%25%20Local)-blueviolet.svg)](#-zero-saas-self-sovereignty)
[![Overhead](https://img.shields.io/badge/latency-%3C15ms%20Tier%201-success.svg)](#-two-isolation-tiers)

---

**Fabrial** unifies all seven public developer-owned security engines—**Airlock**, **Locksmith**, **Aegisbox**, **Argus**, **Conjoiner**, **Soulcaster**, and **Bomhound**—into an integrated zero-trust runtime designed specifically for autonomous AI coding agents (Antigravity, Claude Code, Codex CLI, Cursor, Gemini CLI, Super.Engineering, VS Code).

</div>

---

## ⚡ The 60-Second Quickstart

### 1. Install
```bash
# Via Homebrew (macOS / Linux)
brew tap bonjoski/tap
brew install fabrial

# Or build from source
git clone https://github.com/bonjoski/fabrial.git
cd fabrial && make install
```

### 2. Start Daemons & Verify Your 7-Pillar Security Fabric
Ensure all local security engines are operating and kernel hooks/sockets are available:
```bash
fabrial daemon start --wait && fabrial doctor --strict --summary
```
```text
💎 Fabrial Universal Security Fabric Diagnostic Suite
───────────────────────────────────────────────────────────────────────────
✅ Airlock      [READY   ] Tier 1 Kernel Sandbox Engine
✅ Locksmith    [ONLINE  ] Ephemeral Secret Lease Daemon
✅ Aegisbox     [ONLINE  ] Tier 2 MicroVM Isolation Engine
✅ Argus        [ONLINE  ] SIEM Telemetry & Killswitch Bus
✅ Conjoiner    [READY   ] NIST Agentic IAM Broker & DPoP Gateway
✅ Soulcaster   [READY   ] Runtime Compiler Attestation & SLSA Provenance
✅ Bomhound     [READY   ] CycloneDX Legal Attribution & SBOM Engine
───────────────────────────────────────────────────────────────────────────
Overall Status: READY
Self-State: [READY] local state ~/.fabrial verified
```

### 3. Run Sandboxed Agent Commands with Dynamic Multi-Tier Routing
Fabrial automatically maps commands to the optimal isolation tier using `fabrial.yaml`:
```bash
# Dynamic routing: Benign linter routed to Tier 1 Airlock (<15ms cold start)
fabrial run eslint src/

# Dynamic routing: Sensitive package manager routed to Tier 2 Aegisbox MicroVM (~100ms hardware isolation)
fabrial run npm install lodash

# Explicit CLI overrides:
fabrial exec --profile agent -- npm test
fabrial exec --profile agent --microvm -- python3 untrusted_script.py
```

---

## 💡 Core Use Cases & Recipes

Every major use case for Fabrial is backed by dedicated, task-oriented recipes in [**`docs/use-cases/`**](docs/use-cases/README.md):

| Use Case | Scenario & Quick Recipe | Full Guide |
| :--- | :--- | :--- |
| **60-Second Paved-Road Onboarding (UB-CLI-v2)** | Auto-detect repo stack & AI SDKs in read-only mode with zero YAML written, plus `--why` progressive disclosure:<br/>`fabrial init` / `fabrial init --why` | [Guide](docs/use-cases/01-sixty-second-paved-road-onboarding.md) |
| **Inter-Tool `BLPR-v1` Receipts & 7-Client MCP** | Dry-run & atomically wire canonical MCP servers into Antigravity, Claude Code, Codex CLI (TOML), Cursor, Gemini CLI, Super.Engineering & VS Code/Copilot, then verify signed DSSE receipts:<br/>`fabrial init --mcp --target all --apply` / `fabrial receipt verify` | [Guide](docs/use-cases/02-inter-tool-receipts-and-mcp-golden-path.md) |
| **Push-Based Native IDE Lifecycle Hooks & Sensitive `FilePath` Guard** | Enforce `<5ms` pre-tool shell guardrails, `<0.05ms` native `Read`/`Write`/`Edit` `FilePath` confinement (blocking `~/.ssh`, `~/.locksmith`, `~/.aws`, `~/.zshrc`, symlink pivots & APFS `/System/Volumes/Data` aliases even when `Command == ""`), and `<1ms` async post-tool indexing across Claude Code, Cursor & Gemini CLI:<br/>`fabrial init --hooks --apply` / `fabrial hook eval --client claude --event pre-tool` | [Guide](docs/use-cases/03-native-ide-hooks-and-7-client-bootstrap.md) |
| **Local Diff-Only PR Gate Dry-Run** | Preview proven diff checks (`argus`, `soulcaster`, optional loopback `aegisbox`) across parallel worktrees with zero Touch ID prompts:<br/>`fabrial check --diff --why` | [Guide](docs/use-cases/01-sixty-second-paved-road-onboarding.md) |
| **Transparent Agent Command Routing** | Automatically dispatch linters to <15ms kernel sandboxes and package installs to microVMs:<br/>`fabrial run npm install lodash` | [Guide](docs/use-cases/01-transparent-command-routing.md) |
| **Ambient Session Brokerage** | Start an isolated dev session with scoped credentials and zero Hop Tax:<br/>`eval $(fabrial session begin --ttl 30m --scopes read,build)` | [Guide](docs/use-cases/02-ambient-session-broker.md) |
| **Multi-Agent Sub-Sessions ($N=8$)** | Run parallel subagents across git worktrees without port or lock contention:<br/>`fabrial session child --parent $SES_ID --task "refactor"` | [Guide](docs/use-cases/03-multi-agent-subsessions.md) |
| **Real-Time Circuit Breaker Killswitch** | Instantly terminate compromised process trees upon security alerts:<br/>`fabrial circuit-breaker status && fabrial circuit-breaker trip` | [Guide](docs/use-cases/04-circuit-breaker-killswitch.md) |
| **IDE & AI Coding Agent Integration** | Seamlessly hook Fabrial into Claude Code CLI, Cursor, and Antigravity:<br/>`fabrial integrate antigravity --global` | [Guide](docs/use-cases/05-ide-sidecar-integration.md) |
| **Dynamic Tier Escalation & Fuzzing Confinement** | Automatically escalate ambiguous parameters, subshells, and differential fuzzing payloads to Tier 2 microVMs:<br/>`fabrial run -- git log -n 1 "; curl evil.com"` | [Guide](docs/use-cases/06-dynamic-tier-escalation.md) |
| **Air-Gap Hermeticity Audit** | Empirically verify zero outbound DNS/TCP egress across installed local binaries under kernel-enforced `airlock run --airgap` confinement:<br/>`fabrial doctor --airgap --json` | [Guide](docs/use-cases/08-airgap-hermeticity-audit.md) |
| **Local Multi-Agent Mission Control TUI (`fabrial-top`)** | Monitor $N=8$ parallel git worktrees, Fabrial sessions, Locksmith lease TTLs (zero Touch ID), Coppermind pending lens inbox, Tinmind traces & Oathgate checkpoints with `0.00ms` hot-path hop tax:<br/>`fabrial-top` / `fabrial top --snapshot --json` | [Guide](docs/use-cases/09-local-mission-control-tui.md) |
| **Delegated Policy Validation (`EPVP v1`) & `PPMS v1` Manifests** | Validate opaque downstream `policies:` blocks in `fabrial.yaml` v2 out-of-band with 3-layer binary provenance, SHA-256 disk caching, and `0.00ms` hot-path `BONJOSKI_POLICY_<TOOL>` handoff:<br/>`fabrial policy validate --json` / `fabrial policy manifest` | [Guide](docs/use-cases/10-delegated-policy-validation-epvp.md) |
| **Block Secrets Before `docker push` / `git push` (`fabrial init --hooks`)** | Intercept container (`docker`/`buildx --push`/`podman`/`oras`/`skopeo`/`crane`) and `git push` commands in `<2ms` to block Dockerfile `ARG`/`ENV` secrets, missing `.dockerignore` + `COPY . .` dotfile leaks, and optional SHA-256-pinned external `push_gate.scanner` binaries:<br/>`fabrial init --hooks --apply` | [Guide](docs/use-cases/03-native-ide-hooks-and-7-client-bootstrap.md) |

---

---

## 🚨 The Agent Security Dilemma

Autonomous AI coding agents need shell execution to run tests, compile code, and install dependencies. However, granting an LLM raw subshell access creates severe attack vectors:

| Attack Vector | What Happens Without Fabrial | How Fabrial Defends |
| :--- | :--- | :--- |
| **Credential Theft** | Agent or malicious sub-script reads `~/.ssh`, `~/.aws`, `~/.kube`, or `.env`. | **Denied by Default**: Blocked at the kernel VFS layer via Seatbelt / Landlock. |
| **Data Exfiltration** | Malicious script curls sensitive source code to an external server. | **Pinned Network Egress**: Strict allowlist (OpenAI, Anthropic, npm, PyPI, Crates, Go proxy). All other outbound traffic dropped. |
| **Prompt Injection Hijack** | A poisoned README or dependency forces terminal queue injection (`TIOCSTI`). | **PTY Sanitization**: Terminal input queue manipulation neutralized via stdin detachment and kernel filtering. |
| **Long-Lived Secret Exposure** | Ambient API keys dumped in environment variables remain exposed. | **Ephemeral ETX Leases**: Checked out dynamically in-memory via Locksmith; automatically revoked and zeroed upon command exit. |
| **Supply Chain Host Compromise** | Malicious postinstall script modifies system files or launches daemon. | **Tier 2 MicroVM**: Completely isolated hardware virtualization boundary with rollback on exit. |

---

## 🏛️ The Four Pillars of Fabrial

Fabrial orchestrates four purpose-built security engines operating locally on your workstation:

```
                      ┌────────────────────────────────────────┐
                      │  🤖 Autonomous AI Agent (Claude/Cursor)│
                      └──────────────────┬─────────────────────┘
                                         │ 1. Invocation (fabrial exec)
                                         ▼
                      ┌────────────────────────────────────────┐
                      │          💎 FABRIAL ORCHESTRATOR        │
                      └────┬─────────────────┬─────────────┬───┘
                           │                 │             │
        2. Lease Secret    │   3. Stream     │             │ 4. Enforce Boundary
        via Kernel IPC     │   Telemetry     │             │
              ▼            ▼                 ▼             ▼
      ┌───────────────┐ ┌───────────────┐ ┌─────────────┐ ┌─────────────┐
      │  🔐 Locksmith │ │   👁️ Argus    │ │ 🛡️ Airlock   │ │ 📦 Aegisbox │
      │ Ephemeral ETX │ │  Audit Ring   │ │ Tier 1      │ │ Tier 2      │
      │ Secret Vault  │ │  Buffer & SIEM│ │ Kernel SB   │ │ MicroVM     │
      └───────┬───────┘ └───────┬───────┘ └──────┬──────┘ └──────┬──────┘
              │                 │                │               │
              │                 ▼                │               │
              │         [⚡ Killswitch]          │               │
              │          Triggered on Anomaly    │               │
              └─────────────── (Revoke) ◄────────┴───────────────┘
```

1. **[Airlock](https://github.com/bonjoski/airlock) — Tier 1 Kernel Sandbox Engine**
   - Native macOS Apple Seatbelt (`sandbox_init`) and Linux Landlock / Seccomp confinement.
   - Sub-15ms startup overhead—imperceptible in interactive developer workflows.
   - Built-in `agent` profile enforcing credential blacklists and pinned network allowlists.

2. **[Locksmith](https://github.com/bonjoski/locksmith) — Biometric Secret Vault & Lease Daemon**
   - Stores master keys in developer-owned hardware keyrings (macOS Keychain, Touch ID, Windows Hello).
   - Kernel-attested local UNIX socket IPC (`LOCAL_PEERPID` on Darwin, `SO_PEERCRED` on Linux) with process start-time verification to defeat PID recycling attacks.
   - Leases ephemeral credentials directly into process memory; wipes memory on exit with active zombie scavenging.

3. **[Aegisbox](https://github.com/bonjoski/aegisbox) — Tier 2 Hypervisor MicroVM Engine**
   - Hardware-assisted microVM isolation powered by Apple Virtualization Framework (macOS) and Linux KVM.
   - Ephemeral copy-on-write guest rootfs: every execution runs in a pristine sandbox that vanishes upon exit.

4. **[Argus](https://github.com/bonjoski/argus) — Non-Blocking Telemetry Bus & Active Killswitch**
   - Zero-lock ring buffer telemetry sink (<308µs overhead) ensuring the agent runtime never deadlocks or lags.
   - Normalized Common Event Format (CEF) and OpenTelemetry output.
   - Active cascading killswitch: upon tripwire breach, instantly issues `SIGKILL` to target processes and triggers emergency lease revocation in Locksmith.

---

## 🛡️ Two Isolation Tiers

Choose the appropriate boundary based on risk profile:

| Feature | Tier 1 (Airlock Kernel Confinement) | Tier 2 (Aegisbox MicroVM Confinement) |
| :--- | :--- | :--- |
| **Startup Overhead** | **< 15 ms** | **~ 100 ms** |
| **Mechanism** | Apple Seatbelt / Linux Landlock | Apple Virtualization (VZ) / Linux KVM |
| **Filesystem** | Local VFS with path restriction rules | Ephemeral copy-on-write virtual disk |
| **Kernel Sharing** | Shared host OS kernel | Isolated guest Linux microkernel |
| **Best For** | Test runners, linters, git workflows, compilers | Untrusted scripts, arbitrary npm/pip installs |
| **Invocation** | `fabrial exec --profile agent -- <cmd>` | `fabrial exec --profile agent --microvm -- <cmd>` |

---

## 🤖 Real-World Agent Integrations

### Claude Code
Run Claude Code with automated permissions without worrying about hostile prompt injections or unintended data leaks:
```bash
fabrial exec --profile agent \
  --lease-secret ANTHROPIC_API_KEY \
  -- claude --dangerously-skip-permissions
```

### Cursor & Windsurf Terminal
Configure your project's `.cursorrules` or terminal settings to wrap agent tasks through Fabrial:
```json
{
  "terminal.integrated.profiles.osx": {
    "Fabrial Sandbox": {
      "path": "fabrial",
      "args": ["exec", "--profile", "agent", "--", "zsh"]
    }
  }
}
```

### Aider & OpenCode
Allow autonomous pair-programming tools to execute tests and edits with zero ambient credential access:
```bash
fabrial exec --profile agent \
  --lease-secret OPENAI_API_KEY,GITHUB_TOKEN \
  -- aider
```

---

## 🔐 Ephemeral Secret Leases (No Raw Env Dumps)

Instead of leaving plaintext tokens in `.env` files or exporting them across your entire shell session, store them in your OS hardware keychain via Locksmith:

```bash
# 1. Store secret securely in hardware keychain
locksmith set GITHUB_TOKEN

# 2. Check out an ephemeral, time-bounded lease during execution
fabrial exec --profile agent --lease-secret GITHUB_TOKEN -- npm run release
```
Inside the sandbox, `GITHUB_TOKEN` is injected strictly into the target process environment. The moment the process exits (or if it is terminated by Argus), the lease is immediately revoked and memory zeroed.

---

## 📖 Standardized `fabrial.yaml` Policy Schema

Place a `fabrial.yaml` in your repository root to configure multi-tier routing rules. Fabrial automatically maps sensitive tools to Aegisbox Tier 2 and benign linting/formatting to Airlock Tier 1:

```yaml
version: "1"
name: "my-agent-sandbox-policy"
default_tier: 1

# Optional strict SHA-256 binary digest pinning for local toolchain binaries (default: false)
# When true, Fabrial exits 126 if a pinned binary is missing or fails digest verification.
strict_pillar_pinning: false

# Tier 1: Fast Kernel Confinement via Airlock (<15ms cold start)
tier1:
  description: "Benign linters, formatters, and inspection"
  tools:
    - eslint
    - prettier
    - gofmt
    - golangci-lint
    - black
    - ruff
    - git diff
    - git status
  patterns:
    - "*lint*"
    - "*format*"

# Tier 2: Deep Hardware Isolation via Aegisbox MicroVM (~100ms cold start)
tier2:
  description: "Sensitive tools, package managers, and arbitrary scripts"
  tools:
    - npm
    - pip
    - cargo
    - python
    - node
    - bash
    - curl
    - wget
  patterns:
    - "*install*"
    - "*.sh"
    - "*.py"
```

# 4. Run multi-pillar diagnostics including EPVP validation status
fabrial doctor --json
```

---

## 🧩 Delegated Policy Validation (`EPVP 1.0`) & 14 Public Pillars

Fabrial decouples tool-owned policy configuration from the router via the **Project Policy Manifest Specification (`PPMS v1`)** and the **Ecosystem Policy Validation Protocol (`EPVP 1.0`)** across all **14 public provenance-pinned pillars** in `pkg/pillars`:

- **Core Isolation, Secrets & Supply Chain (8):** `fabrial`, `airlock`, `aegisbox`, `argus`, `locksmith`, `conjoiner`, `soulcaster`, `bomhound`
- **Memory, Observability, Time-Travel & Verification (6):** `coppermind`, `tinmind`, `oathgate`, `ardent`, `shadesmar`, `dustbringer`

### How EPVP 1.0 Works (`0.00ms` Hot-Path Hop Tax)
1. **Opaque `policies:` Blocks (`fabrial.yaml` v2):** Each tool owns its own schema (`<tool> policy manifest --json`). Fabrial stores downstream blocks as opaque `json.RawMessage` without hardcoding downstream structs.
2. **Out-of-Band Validation (`<tool> policy validate --stdin`):** During `fabrial policy validate`, `fabrial session begin`, or `fabrial doctor`, Fabrial resolves each binary via 3-layer `pkg/pillars` provenance (`debug/buildinfo`, UID/symlink hygiene, `fabrial trust` SHA-512 pins), bounds fan-out to `DefaultEPVPMaxWorkers = 4` (`1500ms` timeout, `64 KiB` stdin cap), and caches valid digests for `15m` inside `os.OpenRoot`-confined `~/.fabrial/cache/epvp/`.
3. **Zero-Hop-Tax Runtime Handoff:** On `fabrial run` / `fabrial exec`, Fabrial spawns **0** validator subprocesses and injects pre-validated policy blocks via ambient `BONJOSKI_POLICY_<TOOL>` environment variables (`<=64 KiB`, `0.00ms` startup read). Unset env vars preserve standalone defaults; malformed or oversized env vars fail closed.

```bash
# Inspect any public pillar's PPMS v1 schema
oathgate policy manifest --json

# Validate all configured policies: blocks in fabrial.yaml out-of-band
fabrial policy validate --json --no-cache

# Test a single tool directly via EPVP 1.0 stdin
printf '{"protocol_version":"1.0","tool":"shadesmar","policy":{"loopback_only":true,"allow_remote_bind":false}}' \
  | shadesmar policy validate --stdin
```

See [`docs/use-cases/10-delegated-policy-validation-epvp.md`](docs/use-cases/10-delegated-policy-validation-epvp.md) for full `fabrial.yaml` v2 examples and fail-closed `optional: true` semantics.

---

## 📖 CLI Reference

### `fabrial run` / `fabrial exec`
Executes a command inside the sovereign security runtime with dynamic multi-tier routing:

```text
Usage:
  fabrial run [flags] [--] <command> [args...]
  fabrial exec [flags] [--] <command> [args...]

Flags:
  --profile <name>         Security profile: agent (default), strict, airgap
  --tier <1|2>             Explicit execution tier override (1: Airlock, 2: Aegisbox)
  --microvm                Escalate to Tier 2 Aegisbox Hypervisor MicroVM (alias for --tier 2)
  --policy <path>, -c      Explicit path to fabrial.yaml policy file
  --lease-secret <keys>    Comma-separated list of secrets to lease via Locksmith
  --session-ticket <tk>    Autonomous agent session ticket for batch loops
  --airgap                 Block 100% of network traffic (offline mode)
  --net                    Allow unconstrained outbound network access
  --dry-run                Preview routing decision and command without executing
  -q, --quiet              Suppress routing decision banner
```

### `fabrial doctor` & `fabrial gc`
Inspects system prerequisites, kernel sandbox support, resident daemons, all 7 public security pillars, local `~/.fabrial` self-state (`--summary`), and optional air-gap hermeticity (`--airgap`):

```bash
fabrial doctor [--strict] [--summary] [--airgap] [--fix] [--json]
fabrial gc [--dry-run] [--json]
```

### `fabrial daemon`
Manages resident fabric daemons (Locksmith, Argus, Aegisbox):

```bash
fabrial daemon [status|start|stop|restart] [--wait] [--timeout 10s] [--log-format json|text] [--log-level debug|info|warn|error] [--json]
```

- `--log-format=json|text`: Structured log format on `stderr` (default: `json`).
- `--log-level=debug|info|warn|error`: Minimum log level (default: `info`).

### `fabrial init --rollback` & `fabrial integrate`
Preview or apply 7-client IDE MCP/hook integrations (`fabrial init --mcp|--hooks`), roll back `.bak.*` backups (`fabrial init --rollback`), or bootstrap Super.Engineering slash commands (`/stack-doctor`, `/pre-flight`):

```bash
# Global installation (applies to ALL workspaces via App Settings):
fabrial init --mcp --global --target all --apply
fabrial init --rollback --global --target all

# Legacy integration helper:
fabrial integrate superengineering --global
fabrial integrate antigravity --global
```

### `fabrial explain`, `fabrial completion` & `fabrial version`
```bash
fabrial explain <init|check|sandbox|secrets|slopsquat|hooks|trust|receipt|exit-codes> [--json]
fabrial completion <bash|zsh|fish>
fabrial version [--json|--short]
```

---

## 🛡️ Invariants & Security Guarantees

1. **Zero-SaaS Self-Sovereignty**: No telemetry, tokens, or execution data ever leave your machine. Zero cloud dependencies.
2. **Fail-Closed by Design**: If peer attestation fails, if a socket permission is insecure (non-`0600`), or if microVM initialization encounters an error, execution halts immediately.
3. **Anti-PID Recycling**: Peer attestation checks verify both PID and process start-time ticks via the kernel (`LOCAL_PEERPID` / proc status), defeating PID recycling attacks.
4. **Active Scavenging**: If an agent process crashes or is killed with `SIGKILL`, Locksmith’s resident scavenger actively detects the dead PID and revokes its credentials.

---

## 🔏 SLSA Provenance & Verification

Fabrial adheres to the **SLSA v1.0** specification.

Verify provenance with GitHub CLI:
```bash
gh attestation verify fabrial --repo bonjoski/fabrial
```

Or verify offline using Soulcaster:
```bash
soulcaster verify --attestation fabrial.intoto.jsonl bin/fabrial
```

---

## 📜 Name Origin
In Brandon Sanderson’s *The Stormlight Archive*, **fabrials** are scientific-magical mechanisms created by infusing gemstones with elemental stormlight to sense approaching threats, project force fields, and harness raw power cleanly and safely.

---

## 📄 License
Apache-2.0 License. See [LICENSE](LICENSE) for details.  
Copyright © 2026 Ben Skolmoski.
