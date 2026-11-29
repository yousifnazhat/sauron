# Setup Variations

Sauron is the memory and discipline layer. It makes **zero LLM calls** — your agent client (Claude Code, Codex, any MCP client) owns the model, so use any provider you want: OpenRouter, Anthropic, OpenAI, or a local model via Ollama. Sauron never asks.

Sauron also bundles **no executors**. It does not ship scanners, agents, or C2. Bring whatever you already run — or start with nothing. Three setups, in order of power:

## Variation 1 — Laptop only (works day one)

```bash
pipx install sauron-vault
sauron init ~/vault --demo
cd ~/vault && claude mcp add sauron -- sauron mcp serve
```

You get: the compounding vault, the authorization gate (findings refuse to log without it), evidence-enforced findings, redaction lint, source-fetched research ingestion (arXiv/CVE), and the deception check. Your agent client is the muscle: passive OSINT (whois, DNS, published records) runs fine from a laptop.

Honest limit: **active scanning from your daily driver exposes your personal IP and runs with no isolation.** Sauron's discipline layer can't fix where traffic originates — that's what the next variation is for.

## Variation 2 — Kali attack box (recommended)

All target-facing traffic from a dedicated box; all discipline from sauron. Two ways to arrange it:

**A. Everything on Kali** — sauron and your agent client both run on the box:

```bash
# on Kali:
pipx install sauron-vault
sauron init ~/vault --demo
claude mcp add sauron -- sauron mcp serve
```

Your agent now calls `gate_status`, `log_finding`, and the Kali toolchain (nmap, ffuf, nuclei, sqlmap, httpx) in the same conversation — the discipline layer and the tools are co-located, and every packet leaves from the box.

**B. Orchestrator on your machine, Kali routed in** — agent client + sauron on your laptop, Kali reachable over SSH with a shell/MCP bridge. The pattern for teams whose operator window lives on their own machine:

```bash
claude mcp add kali-shell -- ssh user@kali-box "kali-shell-mcp"   # or your preferred Kali MCP bridge
```

Your agent then calls sauron tools locally and Kali tools through the bridge — same conversation, two execution contexts.

**This is the recommended setup.** The gate blocks engagement actions until authorization is recorded; the Kali tools provide the reach; sauron enforces that every finding carries evidence and no secrets leak at close.

### Executor adapter notes (Kali + live backends)

- **Direct adapter** needs `claude login` in the shell that runs `sauron run-dispatch` —
  the dispatch loop spawns `claude -p` per item; an unauthenticated session
  saves "Not logged in" as evidence (environmental failure, not a sauron failure).
- **Kali is PEP 668**: system `pip install` refuses; use `pipx install sauron-vault`
  (verified on Kali's Python 3.13).
- **artexsafe adapter** talks to `127.0.0.1:8787` on the box. From your laptop,
  forward it: `ssh -fN -L 8787:127.0.0.1:8787 user@kali-box`, then point the
  adapter at `http://127.0.0.1:8787`. The admin password is read from
  `<vault>/.sauron/artexsafe-password` (gitignored marker dir, never in the repo).
- **Decepticon adapter** requires services up: run `decepticon start` once on the
  box (a CLI exit keeps services running); verify with `decepticon status` /
  `decepticon doctor`. The adapter speaks its MCP stdio surface
  (`decepticon mcp serve`) — one session per dispatch.

## Variation 3 — Kali + an executor (the full model)

Add any autonomous executor on top of Variation 2. Sauron deliberately does not fork or bundle any of them:

| Executor | License | Install pointer |
|---|---|---|
| Decepticon | Apache-2.0 | github.com/BitterSecurity/Decepticon |
| Strix | Apache-2.0 | github.com/usestrix/strix |
| HexStrike AI | MIT | github.com/0x4m4/hexstrike-ai |
| ARTEX / artexsafe | AGPL-3.0 | github.com/RuoJi6/ARTEX — AGPL is why it is not bundled |

Why no forks: bundling an executor (a) breaks licensing for AGPL projects, (b) turns sauron into competitor #13 in the agentic-pentest field instead of the executor-agnostic layer none of them ship, and (c) inherits the executor's supply chain — a risk the trojanized-ARTEX-image incident (Nov 2026) demonstrated concretely.

The executor runs the attack loop. Your agent client calls sauron around it: `gate_status` before dispatching active tools, `deception_check` before acting on any discovered credential or path, `log_finding` as results land, `close_engagement` at the end. The executor's own approval mechanisms stay in play — sauron adds the memory and the evidence discipline on top.

## Model providers (all variations)

Sauron has no model dependency. Configure your provider in your agent client:

- OpenRouter: `OPENROUTER_API_KEY` in your client's env — any model on the router
- Anthropic / OpenAI: the client's native auth
- Local: Ollama or vLLM behind a local client

The executor (Variation 3) needs its own provider config per its own docs. Sauron needs none.
