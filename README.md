# sauron

[![CI](https://github.com/yousifnazhat/sauron/actions/workflows/ci.yml/badge.svg)](https://github.com/yousifnazhat/sauron/actions/workflows/ci.yml)
[![Python 3.11+](https://img.shields.io/badge/python-3.11%2B-blue)](https://pypi.org)
[![PyPI](https://img.shields.io/pypi/v/sauron-vault)](https://pypi.org/project/sauron-vault/)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)
[![Tests: 34](https://img.shields.io/badge/tests-34_passing-brightgreen)](tests/)

**The Eye sees everything. It touches nothing.**

Sauron is named for exactly what it is: a disembodied will that coordinates a
fleet of agents it does not control, drawing power from an ever-growing vault
of accumulated craft rather than from any single body. The mapping is one-to-one
with the architecture:

- **The Eye is all-seeing because the corpus compounds.** Every ingested
  paper, advisory, and engagement technique widens what every future
  engagement sees. Executors replan from a model's baseline; Sauron replans
  from your accumulated tradecraft.
- **The Eye has no hands.** Sauron makes **zero LLM calls**. It never scans,
  never exploits, never touches the target. It issues bounded intent;
  executors act.
- **Its servants are bound, not free.** Executors never receive open-ended
  goals — each gets one corpus-derived plan item. Will without a body,
  direction without autonomy.
- **The Eye cannot be deceived.** A honeypot is prompt injection authored by
  the blue team. The deception check reads discovered credentials and paths
  for canary signatures, imperative instructions, planted locations, and
  defender-controlled sinks before your agent uses them — and gates USE
  without ever suppressing a finding.

Keep your executor — Decepticon, ARTEX, Cairn, Strix, HexStrike, anything, or
nothing. Sauron is the memory and discipline layer they lack: a compounding
technique vault, an in-code authorization gate, evidence-enforced findings, a
research-ingestion pipeline, and the fleet dispatch loop.

## Why

Every agentic pentest framework dies with the project it ran. Your executor's
findings live in a database; your technique knowledge lives nowhere. The two
field-documented gaps in the agentic-pentest space are (a) no cross-engagement
compounding memory and (b) no in-code authorization enforcement — the 2026
field survey calls in-code scope checking "largely open ground," and Elastic
Security Labs' source review of five frameworks found *"none of the five
frameworks enforces authorization in code by default."* Sauron ships exactly
those two layers, executor-agnostic, over MCP.

## Quickstart

```bash
pipx install sauron-vault        # bare 'sauron' on PyPI is a 2013 squatter
sauron init ~/vault --demo        # scaffold + two live-fetched seed entries
cd ~/vault
claude mcp add sauron -- sauron mcp serve
```

Then in Claude Code (or Codex, or any MCP client):

```text
> record the authorization gate: target lab.example, scope *.example,
  basis "owned lab", type coordinated-disclosure
> gate status                          # complete: true
> ingest paper 2611.11506             # arXiv source-fetch, never prose
> triage P-001 --decision promote --method-name "Prompt Injection Relative Security"
> log finding ... --evidence recon/nmap.out
> close                                # dedup, backlinks, redaction lint
```

## Setups

Sauron bundles **no executors** (bring whatever you run, or start with nothing):

- **Laptop only** — works day one: vault, gate, discipline, passive OSINT.
- **Kali attack box — recommended** — all target-facing traffic from a dedicated box, tools co-located. See `SETUP.md`.
- **Kali + executor add-ons** — the fleet adapters, verified against live backends (see `docs/integration-repro.md`): artexsafe (HTTP API) today; more executors land per the same adapter interface. See `SETUP.md`.

## The fleet loop

```
gate record (4 fields) → start-engagement --surface <s>
  → engagement_plan: corpus-driven items, stage × state filtered
  → run-dispatch: round-robin across the fleet
      (direct / artexsafe / your adapters; --cross-validate sends every
       item to every executor; --limit N caps the round)
  → coverage gate REFUSES close while items are untested (return-to-untested)
  → close: dedup + cross-executor blind-spot delta + redaction lint
```

The lethality delta: ARTEX and Cairn replan from state × model-baseline
knowledge; Sauron replans from state × **your compounded corpus**. Executors
stop when their planner is satisfied; the coverage gate sends them back until
every declared item is finding-or-evidence.

## What it enforces

- **Authorization gate** — 4 fields (target, scope, basis, engagement type), blocked-until-complete, archived audit trail. Findings refuse to log without it.
- **Evidence-per-finding** — `log_finding` rejects findings without an on-disk evidence artifact. No evidence, no finding.
- **Status verbs** — Reported / Vendor-confirmed / Public. "Patched" without written vendor sign-off is rejected by the lint.
- **Redaction lint** — close aborts while live secrets (Stripe keys, AWS keys, JWTs, private keys) remain in findings.
- **Deception check** — tiered pre-action honeypot detection: a canary-registry match or two-plus signals is STOP-alert-the-operator; a single ambiguous signal is *uncertain* — logged with provenance and validated non-triggeringly, never suppressed, never a stop.

## Tools

CLI: `init`, `ingest paper|advisory`, `gate record|status|clear`, `triage`,
`log-finding`, `close`, `deception check`, `state record`,
`start-engagement`, `run-dispatch`, `coverage status`, `mcp serve`.
MCP: the same surface as **14 tools** for any agent client — your agent
client owns the model (any OpenRouter/Anthropic/OpenAI/local key).

## License

Apache-2.0.
