# Adapter integration proof — live backends on Kali

Every claim below was executed against the running backends on the attack
box (Decepticon 2.2.2, artexsafe = audited ARTEX v0.3.15), not inferred.
Commands reproduce on a box where both backends are installed and running.

## artexsafe (HTTP API) — full chain verified

| Step | Verified |
|---|---|
| `POST /api/auth/login` `{"username":"ARTEX","password":...}` | 200 → `{"token": jwt}`; bad password → 401 |
| `POST /api/tasks` `{"name","description","goal","seed_first_intent":true}` | **201 Created** → taskDTO with `id`, `status: created` |
| worker execution | seeded intent ran the test goal to completion — `GET /api/tasks/{id}` → `status: done` |
| `GET /api/exploration/findings?task={id}` | 200 → FindingDTO list (`vulnclass`, `name`, `severity`, `summary`, `evidence`) |

Bugs found and fixed while verifying:
- adapter rejected 201 as failure (createTask's normal response)
- wrong task body (`target`/`scope` do not exist; real fields are
  `name`/`description`/`goal`, profiles default to the active one)
- wrong findings path (`/api/tasks/{id}/findings` → real:
  `/api/exploration/findings?task={id}`)

Reproduce (box-local):
```
pipx install sauron-vault
python - <<'EOF'
from pathlib import Path
from sauron.executors.base import PlanItem
from sauron.executors.artexsafe_adapter import ArtexsafeAdapter
ad = ArtexsafeAdapter(Path("/tmp/vault"), base_url="http://127.0.0.1:8787",
                      password_file="/tmp/vault/.sauron/artexsafe-password")
item = PlanItem(id="repro", title="t", surface="llm-agent", stage="recon",
                method_ref="Methods/X.md", instructions="…bounded…",
                gate_context={"target":"lab.example","scope":"*.example",
                              "basis":"owned lab","engagement_type":"coordinated-disclosure"})
print(ad.dispatch(item))
EOF
```

## Decepticon (MCP stdio) — surface + dispatch verified

Live MCP handshake: serverInfo `decepticon 1.30.0`, **21 tools**. The
dispatch surface is `decepticon_start_engagement(targets, instruction,
scan_mode, engagement_name, out_of_scope)` → `{thread_id, run_id, status}`
— plus `decepticon_engagement_status(thread_id)` and
`decepticon_engagement_findings(engagement_name, include_sarif)`.

Raw dispatch proof (before the adapter existed): a one-burst stdio session
dispatched engagement `sauron-probe` — thread created via
`POST :2024/threads`, run started, and the graph executed the bounded goal
to `status: "success"` with `findings_available: false`.

Wrapper behaviors the adapter must respect (all verified live):
1. **stdin EOF is a shutdown signal** — close early and in-flight calls die
   silently. The adapter holds stdin open and reads until every id answers.
2. **one-burst writes** — phased writes (initialize → wait → rest) spawn the
   per-call `docker compose exec` but never deliver the call to the backend;
   writing initialize + initialized + calls in one burst is the pattern that
   reliably reaches langgraph.
3. **latency** — a `start_engagement` call costs ~3–5 min through the wrapper
   (per-call container exec). Dispatch is async: the adapter records the
   thread_id and returns; long-run polling is the operator's/benchmark's job.

## Fleet

`build_fleet` registers every adapter whose `available()` passes:
direct (claude CLI present), decepticon (binary + services up),
artexsafe (API reachable + password file present).
`dispatch_round` round-robins items across the fleet;
`--cross-validate` sends every item to every executor and the per-attempt
coverage records become the close-time blind-spot report.
