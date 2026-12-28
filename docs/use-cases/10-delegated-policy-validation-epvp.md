# 10. Delegated Policy Validation (`EPVP v1`) & `PPMS v1` Manifests

> **Use Case:** Author tool-owned configuration blocks in `fabrial.yaml` v2 (`policies:`) without hardcoding downstream schemas inside Fabrial, overlay signed `policy_cache.json` bundles with authoritative whole-block precedence, validate out-of-band with fail-closed binary provenance, and hand off policies at `0.00ms` hot-path hop tax via `BONJOSKI_POLICY_<TOOL>`.  
> **Primary Commands:** `fabrial policy validate`, `fabrial policy manifest`, `fabrial policy effective --json --explain`, `fabrial doctor --summary --json`, `fabrial auth pull`

---

## 1. Overview

In `fabrial.yaml` v2, downstream security tools own their own policy schemas via the **Project Policy Manifest Specification (`PPMS v1`)** ([`docs/schemas/ppms-v1.json`](../schemas/ppms-v1.json)) and validate raw configuration blocks via the **Ecosystem Policy Validation Protocol (`EPVP v1`)**:

1. **Zero Schema Coupling:** Fabrial stores each tool's policy under `policies:` as an opaque JSON block (`map[string]json.RawMessage`).
2. **Out-of-Band Validation (`0.00ms` Hot-Path Tax):** Validation runs only during `fabrial policy validate`, `fabrial session begin`, or `fabrial doctor` — never during hot-path `fabrial run` / `fabrial exec`.
3. **3-Layer Binary Provenance & Stdin Isolation:** Fabrial resolves tool binaries via `pkg/pillars` (Go `debug/buildinfo`, UID/parent-dir/symlink hygiene, and `fabrial trust` SHA-256 pinning) and pipes policy JSON strictly over `stdin` (`<tool> policy validate --stdin`), never `argv`.
4. **Symlink-Safe SHA-256 Caching:** Valid verdicts are cached under `~/.fabrial/cache/epvp/` (`0700` dir, `0600` files via `os.OpenRoot`) with a bounded 4-worker concurrency pool for $N=8$ parallel subagents.

---

## 2. Example `fabrial.yaml` (v2)

```yaml
version: "2.0"
default_tier: 1

policies:
  airlock:
    profile_mode: strict
    block_loopback_net: true
    strict_home: true
    max_startup_ms: 15
  argus:
    optional: true
    strict_slopsquatting: true
    action_on_breach: SIGKILL
    min_package_age_hours: 72
```

- Mandatory tool blocks **fail closed** if the tool binary is missing or rejects the policy.
- Adding `optional: true` inside a tool block (or `optional_policies: { argus: true }`) skips validation cleanly when that optional tool is not installed, while stripping `optional` before sending the block to strict `additionalProperties: false` validators.

---

## 3. Signed Policy Cache Precedence, Pinning & Isolation

When a signed `policy_cache.json` (`FABRIAL_POLICY_FILE`) or enrollment file (`FABRIAL_AUTH_FILE`) is present:

1. **Standalone vs. Enrolled Mode:** When neither `FABRIAL_AUTH_FILE` nor `policy_cache.json` exists, Fabrial runs in standalone local `fabrial.yaml` mode. If `FABRIAL_AUTH_FILE` exists without `policy_cache.json`, operational commands fail closed (exit `11`) and direct operators to `fabrial auth pull`.
2. **Pinned Authority Required:** Whenever `policy_cache.json` exists (symlinks refused via `os.Lstat` + `os.OpenRoot`), Fabrial requires a pinned `ML-DSA-87` authority key via `FABRIAL_AUTHORITY_PUBKEY` or `FABRIAL_AUTH_FILE` (`authority_public_key`), and verifies signature, trusted signer, and `valid_until` expiry fail-closed. Unpinned self-signed caches are rejected.
3. **Whole-Block Authoritative Replacement:** Signed `EffectivePolicies()` blocks completely replace local `fabrial.yaml` entries for the same tool (unverified local-only fields are discarded with a concise warning); tools absent from the signed bundle retain their `fabrial.yaml` block.
4. **Provenance Introspection:** Run `fabrial policy effective --json --explain` or `fabrial doctor --summary --json` to inspect `signed` vs. `standalone` provenance, per-tool sources, and override warnings.
5. **Startup Self-Enforcement (`BONJOSKI_POLICY_FABRIAL`):** Fabrial enforces `BONJOSKI_POLICY_FABRIAL` (`default_tier`, `required_tiers`, `max_subagent_workers`, `escalate_shell_builtins`, `fail_closed_on_error`) fail-closed at startup (`64 KiB` cap, strict unknown-field / duplicate-key / trailing-token rejection, redacted UB-CLI-v2 JSON errors).
6. **Recovery & Diagnostic Exemptions:** `fabrial doctor`, `fabrial auth pull`, `fabrial version`, `fabrial --help`, `fabrial policy manifest`, and `fabrial policy validate` remain exempt across cache-verification and env-policy failures so operators can always diagnose and recover.

---

## 4. Verification Commands

```bash
# 1. Inspect Fabrial's own PPMS v1 policy manifest
fabrial policy manifest --json

# 2. Validate every downstream policy block declared in fabrial.yaml (with 3-layer provenance)
fabrial policy validate
fabrial policy validate --json --no-cache

# 3. Validate a Fabrial policy block directly via EPVP v1 stdin
echo '{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock","max_subagent_workers":8}}' \
  | fabrial policy validate --stdin

# 4. Inspect effective merged policies and signed-vs-standalone provenance
fabrial policy effective --json --explain

# 5. Run multi-pillar diagnostics including policy cache provenance status (PASS/WARN/FAIL)
fabrial doctor --summary --json
```

---

## 5. Zero-Hop-Tax Hot-Path Handoff & Untrusted Workload Stripping

During `fabrial run -- <cmd>`, Fabrial never invokes validators on the hot path. Instead, it injects pre-validated compact JSON blocks directly into trusted ecosystem CLI environments (capped at `64 KiB` per tool and `128 KiB` aggregate across all `BONJOSKI_POLICY_*` bindings to prevent `execve` `ARG_MAX`/`E2BIG` failures):

```text
BONJOSKI_POLICY_AIRLOCK={"block_loopback_net":true,"max_startup_ms":15,"profile_mode":"strict","strict_home":true}
BONJOSKI_POLICY_ARGUS={"action_on_breach":"SIGKILL","min_package_age_hours":72,"strict_slopsquatting":true}
```

For untrusted workloads routed through `airlock` or `aegisbox`, Fabrial strips all sibling `BONJOSKI_POLICY_*` bindings and forwards only the sandbox's own `BONJOSKI_POLICY_AIRLOCK` or `BONJOSKI_POLICY_AEGISBOX` variable.

## 6. Structured Exit Codes

- `0`: Success
- `1`: Runtime error or strict doctor degradation
- `2`: Usage / unknown flag / conflicting flags
- `10`: Malformed or schema-invalid `BONJOSKI_POLICY_FABRIAL`
- `11`: Signed `policy_cache.json` verification failure (tampered, symlinked, expired, unpinned, untrusted signer, missing on enrolled host) or `BONJOSKI_POLICY_*` byte-cap exceeded
- `12`: Runtime `[POLICY_BLOCK]` enforcement denial (e.g., `--tier 1` downgrade or `max_subagent_workers` limit)
- `20`: Workspace poisoning gate block
- `126`: Pinned pillar missing or digest mismatch
