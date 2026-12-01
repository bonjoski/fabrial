# 10. Delegated Policy Validation (`EPVP v1`) & `PPMS v1` Manifests

> **Use Case:** Author tool-owned configuration blocks in `fabrial.yaml` v2 (`policies:`) without hardcoding downstream schemas inside Fabrial, validate them out-of-band with fail-closed binary provenance, and hand them off at `0.00ms` hot-path hop tax via `BONJOSKI_POLICY_<TOOL>`.  
> **Primary Commands:** `fabrial policy validate`, `fabrial policy manifest`, `fabrial doctor --json`, `fabrial session begin`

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

## 3. Verification Commands

```bash
# 1. Inspect Fabrial's own PPMS v1 policy manifest
fabrial policy manifest --json

# 2. Validate every downstream policy block declared in fabrial.yaml (with 3-layer provenance)
fabrial policy validate
fabrial policy validate --json --no-cache

# 3. Validate a Fabrial policy block directly via EPVP v1 stdin
echo '{"protocol_version":"1.0","tool":"fabrial","policy":{"default_tier":"airlock","max_subagent_workers":8}}' \
  | fabrial policy validate --stdin

# 4. Run multi-pillar diagnostics including EPVP validation status
fabrial doctor --json
```

---

## 4. Zero-Hop-Tax Hot-Path Handoff

During `fabrial run -- <cmd>`, Fabrial never invokes validators on the hot path. Instead, it injects pre-validated compact JSON blocks directly into the child process environment:

```text
BONJOSKI_POLICY_AIRLOCK={"block_loopback_net":true,"max_startup_ms":15,"profile_mode":"strict","strict_home":true}
BONJOSKI_POLICY_ARGUS={"action_on_breach":"SIGKILL","min_package_age_hours":72,"strict_slopsquatting":true}
```
