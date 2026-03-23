# agentsec-lite

[![Built by Capxel Security](https://img.shields.io/badge/Built%20by-Capxel%20Security-111827?style=flat-square)](https://capxelsecurity.com)

`agentsec-lite` is a lightweight TypeScript CLI that audits OpenClaw workspaces and skills for the most common security failures: exposed secrets, permissive file access, risky skill scripts, weak network posture, insecure config, memory leakage, git hygiene issues, and unsafe runtime settings.

## Problem Statement

Agent workspaces accumulate secrets, scripts, logs, and remote tooling quickly. A single unsafe skill or exposed gateway can turn a local productivity tool into a machine compromise. `agentsec-lite` provides a fast, actionable security scan for that environment.

## Install

```bash
npx agentsec-lite scan
```

Or install locally for development:

```bash
npm install
npm run build
```

To run locally without publishing:

```bash
npx tsx src/index.ts scan
node dist/index.js scan
```

## Usage

```bash
# Scan the current directory or auto-detected workspace root
agentsec-lite scan

# Scan a specific workspace
agentsec-lite scan --path ~/my-agent-workspace

# Run only selected checks
agentsec-lite scan --checks secrets,permissions,skills

# Emit JSON
agentsec-lite scan --json

# Audit a local skill
agentsec-lite audit-skill ./skills/example-skill

# Audit a remote skill repo
agentsec-lite audit-skill https://github.com/user/some-skill
```

## What It Checks

1. `secrets` — OpenAI, Anthropic, AWS, GitHub, Stripe, and private-key exposure.
2. `permissions` — root execution, world-readable sensitive files, weak workspace permissions.
3. `skills` — `curl | bash`, `eval`, `exec`, `rm -rf`, obfuscation, and remote downloads.
4. `network` — gateway binding, weak tokens, exposed ports, insecure tunnels.
5. `config` — plaintext credentials, weak remote access setup, unsafe auth defaults.
6. `memory` — secrets, PII, oversized memory files, and missing gitignore coverage.
7. `git` — missing ignores, tracked sensitive files, and recent history secret scans.
8. `runtime` — disabled sandboxing, unrestricted execution policy hints, and cron review.

## Example Output

```text
🔒 AgentSec Lite — Security Scan Report
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
Scanned: /Users/agent/.openclaw/workspace
Time: 2.3s | Files: 147 | Checks: 8

OVERALL SCORE: 72/100 (B)

 ✅ Permissions ............ PASS (10/10)
 ⚠️ Secrets ................ WARN (7/10) — 2 findings
 ❌ Network ................ FAIL (3/10) — 1 finding
 ✅ Config ................. PASS (9/10)
 ⚠️ Skills ................. WARN (8/10) — 1 finding
 ✅ Memory ................. PASS (10/10)
 ⚠️ Git .................... WARN (7/10) — 3 findings
 ✅ Runtime ................ PASS (9/10)

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━
FINDINGS (6)
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

❌ CRITICAL: Gateway bound to 0.0.0.0
   File: openclaw.json
   Fix: Change gateway.host to "127.0.0.1"

⚠️ HIGH: API key found in git-tracked file
   File: TOOLS.md:15
   Fix: Move the key to `.env` and rotate it
```

## Output Modes

- Default terminal output includes colorized category summaries and findings.
- `--json` returns a machine-readable report with category scores, findings, and metadata.

## OpenClaw Skill Usage

The included `SKILL.md` lets OpenClaw agents run `agentsec-lite scan`, summarize findings, and offer simple follow-up fixes like adding sensitive paths to `.gitignore`.

## Development

```bash
npm install
npm run build
node dist/index.js scan --path .
```

## License

MIT. See `LICENSE`.
