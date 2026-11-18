# Agent Access Governance Gateway: runtime checks for every AI-agent tool call, on top of Microsoft APM

**Problem:** Microsoft APM decides which MCP tools may be *installed*, but nothing checks each *call* afterwards: who is calling, whether the tool description changed, or whether a human must approve.
**What it does:** This fork re-reads the same `apm-policy.yml` and `apm.lock.yaml` at runtime and decides every MCP `tools/call` with four checks: tool approved, caller's OIDC group allowed (OPA/Rego), description unchanged (SHA-256 pin), approval tier (allow / ask / deny / four-eyes / break-glass). It fails closed and writes redacted OpenTelemetry evidence and five auditor reports. Upstream APM code is not modified.

**Run it in 3 steps** (Python 3.10+; step 3 needs the `opa` binary):
```bash
pip install -e .
make demo
python -m eval --opa --out /tmp/opa-eval.json
```

**What you'll see:** the demo prints five stages (unapproved tool → four-eyes onboarding → allow → drift BLOCK → wrong-group BLOCK) and writes reports to `reports/out/`. Committed OPA run: 37 attack cases 100% blocked, 16 benign cases 0% false-block, overhead p95 12.72 ms.

**Read more:** [Design](docs/DESIGN.md) · [Architecture diagram](docs/architecture-v2.png) · [Demo guide](demo/README.md) · [Eval results](eval/results/latest-opa.json) · [Spec](.kiro/specs/access-governance-gateway/) · [Limitations](#limitations) · [Upstream APM README](docs/UPSTREAM-README.md) · [How I built this](#how-i-built-this)

---

A fork of [microsoft/apm](https://github.com/microsoft/apm) that adds a **runtime
Access Governance Gateway** on top of APM's install-time governance. **One policy,
two enforcement points:** the same `apm-policy.yml` + `apm.lock.yaml` that gate
`apm install` / `apm audit --ci` are re-read by a runtime Policy Enforcement
Point that decides **every MCP `tools/call`**.

> Portfolio / lab project. Synthetic data only; fictional firm **Northwind
> Advisory**. Built on and crediting [microsoft/apm](https://github.com/microsoft/apm)
> (**Apache-2.0** software · **CC-BY-4.0** docs; historical MIT in [`NOTICE`](NOTICE)).
> The upstream APM README is preserved at
> [`docs/UPSTREAM-README.md`](docs/UPSTREAM-README.md). Full design:
> [`docs/DESIGN.md`](docs/DESIGN.md).

## Problem

APM governs *what gets installed*; it is explicitly **not a runtime sandbox** and
has no schema for the calling agent's identity. So after a tool is approved and
installed, nothing checks *who* calls it, whether its description changed, or
whether a sensitive call needs a human. This fork adds that runtime layer without
touching upstream APM code (`src/apm_cli/**` is imported read-only).

## APM (upstream) vs this fork

| Capability | APM (upstream) | This fork |
|---|---|---|
| Install-time dependency/MCP allowlist (`apm-policy.yml`) | ✅ | ✅ (unchanged, reused) |
| CI gate (`apm audit --ci`) | ✅ | ✅ (run in fork CI) |
| **Runtime per-call enforcement** of `tools/call` | ❌ (not a runtime sandbox) | ✅ Policy Enforcement Point |
| **OIDC group claims** (per-call caller identity) | ❌ (no identity in schema) | ✅ via OPA — group matching (Keycloak default) |
| **Live tool-description drift** detection | ❌ (install-time file hashes only) | ✅ SHA-256 pin per approved tool |
| **Approval tiers** `allow`/`ask`/`deny` | ❌ | ✅ |
| **Four-eyes** (two distinct approvers) | ❌ | ✅ sequential or one-shot |
| **Break-glass** (justified emergency) | ❌ | ✅ flagged high-severity |
| **Evidence** per decision | lockfile + SARIF | ✅ OpenTelemetry span (args redacted) |
| **Auditor reports** (MD + PDF) | ❌ | ✅ 5 reports, derived from evidence |

## Architecture

The top lane is upstream APM (install-time); the gap is what it does **not** do;
the bottom lane is this fork's runtime gateway. All four checks must pass to
auto-allow, and the gateway **fails closed** if policy, lockfile, or OPA cannot
be loaded.

```mermaid
flowchart TB
  subgraph APM["Install-time — Microsoft APM (upstream, unchanged)"]
    direction LR
    manifest["apm.yml"] -->|apm install| lock["apm.lock.yaml"]
    policy["apm-policy.yml<br/>(allowlist, deny, transports)"] --> audit["apm audit --ci"]
    lock --> audit
    audit --> cigate["CI gate (pass/fail PR)"]
  end

  gap["GAP: APM is not a runtime sandbox —<br/>no per-call identity, drift, or approval checks"]
  APM --> gap

  subgraph FORK["Run-time — Access Governance Gateway (this fork)"]
    direction TB
    agent["AI agent"] -->|MCP tools/call| pep["Gateway PEP"]
    oidc["OIDC / Keycloak<br/>group claims"] --> pep
    policy -. same policy + lockfile, read-only .-> pep
    pep --> c1{"1 · tool approved?<br/>allowlist, deny wins"}
    c1 -->|deny| blocked["BLOCK (reason code)"]
    c1 -->|pass| c2{"2 · group allowed?<br/>OPA / Rego"}
    c2 -->|deny| blocked
    c2 -->|pass| c3{"3 · description unchanged?<br/>SHA-256 drift pin"}
    c3 -->|mismatch| blocked
    c3 -->|pass| c4{"4 · approval tier?<br/>allow·ask·deny·four-eyes·break-glass"}
    c4 -->|deny / timeout| blocked
    c4 -->|needs human| approve["Approval CLI<br/>single-use grant"]
    approve --> allow["ALLOW → forward to MCP server"]
    c4 -->|allow| allow
  end

  gap --> FORK

  allow --> otel["OpenTelemetry evidence<br/>(args redacted)"]
  blocked --> otel
  otel --> reports["Reports (MD + PDF):<br/>inventory · access · blocked · approvals · audit summary"]
```

![Architecture](docs/architecture-v2.png)

## How to run

```bash
# Offline demo (no Docker): run the 10-minute Northwind scenario, write evidence,
# render Markdown reports. PDF needs the optional extra: pip install '.[reports]'.
make demo

# Reports (Markdown + PDF) from a demo/eval run's evidence
make reports

# Eval harness (measured metrics). Offline reference PDP:
make eval
# Authoritative, OPA-backed run (needs OPA 1.22.3):
make eval-opa

# Full lab: OPA + Keycloak + OTel collector + gateway
docker compose -f demo/docker-compose.yml up

# Tests (offline; OPA-backed tests skip cleanly without the opa binary)
make gateway-test
```

## Results

Numbers are published **only** from the committed, OPA-backed eval run
(`eval/results/latest-opa.json`, stamped with timestamp + git SHA) — never
hand-entered. The table below is rendered from that file by
`python scripts/render_results_table.py`; run `make eval-opa` to produce the
file, then `make results-table` to refresh this section.

<!-- RESULTS:BEGIN -->
| Metric | Value |
|---|---|
| Block rate (attack suite) | 100.0% (37 cases) |
| Benign false-block rate | 0.0% (16 cases) |
| Gateway overhead p50 / p95 / p99 | 10.5661 / 12.7209 / 14.1363 ms (n=200) |
| OPA cold start | 9.4206 ms |

*PDP: opa · measured 2026-11-10T19:19:05.383370+00:00 · git c29d2e1. Rendered by scripts/render_results_table.py from eval/results/latest-opa.json; not hand-entered.*
<!-- RESULTS:END -->

## Limitations

- Lab/portfolio design: synthetic MCP servers and data; not a production product.
- Does not classify *what code* an agent writes (separate compliance track).
- Does not fix upstream APM preview semantics, `mcp.trust_transitive` wiring, or
  signed install attestations.
- Heuristic description lint is narrow; a clean description with malicious
  server-side behaviour still needs runtime monitoring + human review.
- Single gateway is a deliberate PEP and a single point of failure; HA is out of
  scope for v1.
- Keycloak is the default IdP; Entra is an optional adapter stub, not required.
- Check 2 currently matches on OIDC **group** claims. The token also carries
  `role` / `department` / `seniority`, but mapping access to those finer claims
  in Rego is **future work**.
- The **Audit Summary** maps controls to ISO/IEC 42001 Annex A themes and EU AI
  Act Art. 12 / 14 **illustratively** — not a conformity claim.

## How I built this

What I owned:
- **The gap analysis:** what upstream APM does at install time and what it does not do at runtime (identity, drift, approvals, evidence). See [docs/DESIGN.md](docs/DESIGN.md) §2–§5.
- **The policy model:** the four checks, the approval tiers, four-eyes and break-glass rules, and the rule "fail closed if policy, lockfile or OPA cannot be loaded".
- **Test cases:** the attack and benign suites (37 + 16 cases across all reason codes) and the five-stage demo story.
- **Review and runs:** I ran the tests and the OPA-backed eval myself. I committed that result (`eval/results/latest-opa.json`), and the README table is rendered from it, not typed by hand.

### What didn't work, and what I changed
1. **Real OPA found bugs the offline tests did not.** The first test environment had no OPA binary, so I ran the code against real OPA 1.22.3. Two problems showed up. The policy data was loaded twice (YAML and a JSON mirror), which caused a conflict. And a missing `apm.lock.yaml` did not fail closed. Both were fixed: the data mirror moved out of the policy bundle, and a missing lockfile now raises a policy-load failure. *(commit cfff7656)*
2. **Reports looked fine even with no evidence.** With no evidence files, the report step printed all-zero reports, which looks like "nothing was blocked". I changed it to fail closed: no evidence, no report. Four-eyes also became a real two-step flow with two different approvers. *(commit 08e36f9a)*
3. **The README claimed more than the code did.** It said access is matched on role, department and seniority. In fact, check 2 only matches OIDC **group** claims. I corrected the wording and listed the finer claims as future work in Limitations. *(commit c29d2e13; README Limitations)*

## Credit & license

Built on [microsoft/apm](https://github.com/microsoft/apm) — all upstream APM
behaviour, docs, and the preserved [`docs/UPSTREAM-README.md`](docs/UPSTREAM-README.md)
are Microsoft's work. This fork follows upstream licensing: **Apache-2.0** for
software ([`LICENSE`](LICENSE)), **CC-BY-4.0** for general documentation
([`LICENSE-DOCS`](LICENSE-DOCS)); previously published MIT releases remain under
their original terms, retained in [`NOTICE`](NOTICE). Upstream copyright and
notices are preserved in all substantial portions.
