<p align="center">
  <img src="docs/assets/banner-readme-1280x320.png" alt="SecureMyVPS" width="100%">
</p>

<h1 align="center">securemyvps</h1>

<p align="center">
  Guided VPS hardening with rollback safety — built on <a href="https://github.com/vpsinspect/vpsinspect">vpsinspect</a>
</p>

<p align="center">
  <a href="https://github.com/securemyvps/securemyvps/actions/workflows/ci.yml"><img src="https://github.com/securemyvps/securemyvps/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://github.com/securemyvps/securemyvps/releases/latest"><img src="https://img.shields.io/github/v/release/securemyvps/securemyvps?color=4ade80" alt="Latest release"></a>
  <a href="LICENSE"><img src="https://img.shields.io/github/license/securemyvps/securemyvps" alt="License: MIT"></a>
</p>

---

## What this repo does

**securemyvps** turns a **vpsinspect** audit into an actionable plan, then optionally **applies** a small set of remediations with backups and rollback. It is meant for operators who already ran (or will run) a read-only audit and want guardrails before changing SSH or firewall settings.

| Command | Purpose |
|---|---|
| `plan` | Re-audit in-process, list automatable fixes (by rule ID and risk), print the hardening **guide** |
| `apply` | After `--dry-run` / `--yes`, apply selected fixes; arms rollback metadata |
| `confirm` | Commit a backup after you verified SSH access |
| `undo` | Restore from a backup ID |

**Requires root** for `apply` and `undo`. **Audit + plan** can be tried without applying anything.

## How the two repos fit together

```text
  vpsinspect          securemyvps
  ───────────         ─────────────
  audit.sh      ──►   harden.sh plan
  --guide-only  ──►   plan (includes guide)
  JSON / score  ──►   plan / apply (same checks engine)
```

- **[vpsinspect](https://github.com/vpsinspect/vpsinspect)** — read-only inspection, scoring, and `--guide` playbook output. Use this when you only want evidence and recommendations.
- **securemyvps (this repo)** — same checks bundled in-process, plus **plan / apply / confirm / undo** for a subset of rules (updates, SSH drop-in, UFW on supported hosts). Disruptive steps stay explicit; lockout-prone changes expect keys and confirmation.

## Quick start

**Recommended path:** read-only audit first, then plan on the same machine.

```bash
# 1) Read-only audit (sibling project)
curl -fsSL https://github.com/vpsinspect/vpsinspect/releases/latest/download/audit.sh | sudo bash

# 2) Plan + guide (no changes)
curl -fsSL https://github.com/securemyvps/securemyvps/releases/latest/download/harden.sh | sudo bash -s -- plan

# 3) Preview changes, then apply when ready
curl -fsSL https://github.com/securemyvps/securemyvps/releases/latest/download/harden.sh | sudo bash -s -- apply --dry-run
curl -fsSL https://github.com/securemyvps/securemyvps/releases/latest/download/harden.sh | sudo bash -s -- apply --yes --risk safe --only VPS-UPD-001
```

Release assets (`harden.sh`, binaries, `SHA256SUMS.txt`, Cosign bundles) are published per tag on [Releases](https://github.com/securemyvps/securemyvps/releases).

## Build from source

```bash
make vendor build test
./securemyvps plan
sudo ./securemyvps apply --dry-run --yes
```

## What `apply` can automate (v0.1)

Automation targets **failed or warning** checks only. Examples:

| Rule ID | Risk | Summary |
|---|---|---|
| `VPS-UPD-001` | safe | Enable unattended security updates (apt) |
| `VPS-SSH-CRYPTO` | moderate | Modern SSH KEX/ciphers in a drop-in |
| `VPS-SSH-002`, `VPS-SSH-003` | disruptive | Disable password auth / root SSH (drop-in + `sshd -t`) |
| `VPS-FW-001` | disruptive | UFW default deny + allow SSH (with rollback timer) |
| `VPS-WEB-001`, `VPS-FW-002` | disruptive / moderate | DOCKER-USER: Cloudflare-only 80/443 + drop other published TCP ports |

`apply` can install **DOCKER-USER** ingress guards for **`VPS-WEB-001`** (Cloudflare-only on 80/443) and **`VPS-FW-002`** (drop other published ports). Bindings stay on `0.0.0.0` until you change compose files; re-audit to confirm the score moves.

## Safety model

- **Dry-run first:** `apply --dry-run` shows actions without writing.
- **Explicit consent:** `apply` refuses to run without `--yes` (or dry-run).
- **Backups + rollback:** disruptive apply paths record state; use `confirm` / `undo --id …` per command help.
- **Re-audit:** plan/apply runs checks before and after so you see score movement in the output.

Run from a **second SSH session** before disabling password authentication or tightening firewall rules.

## Status

**v0.1 MVP** — plan/apply/confirm/undo, `harden.sh`, and in-process **vpsinspect** audit with the same rich plan report (score bar, priority guide, LLM copy block). Not a full CIS benchmark; focused on the same checklist family as vpsinspect.

## Verify a release

```bash
gh attestation verify dist/securemyvps_* -R securemyvps/securemyvps
sha256sum -c SHA256SUMS.txt
```

## License

[MIT](LICENSE)