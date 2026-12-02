# Awesome-list submissions — outcomes ledger

Historical log of prompt-shield submissions to third-party catalogs
and awesome-lists. **Not a to-do list.** Items here are closed one
way or another; do not re-submit without a reason that is new since
the last outcome.

## Rule

prompt-shield has a standing no-outreach rule — organic growth
through PyPI presence, arXiv/Zenodo prior art, well-configured
repo metadata, and MCP/framework-integration registries. Repeat
submissions to a list that already ignored or rejected the first
one are campaigning, not earned listing — don't do that.

## Ledger

| Target | Shape | Outcome | Date |
|---|---|---|---|
| **corca-ai/awesome-llm-security** | Tools section | PR #97 — **closed by maintainer**, then closed on our side 2026-09-24 after follow-up went unanswered. Target repo last pushed 2025-08; dormant. | 2026-03 → 2026-09 |
| **tldrsec/prompt-injection-defenses** | Guardrails / Firewalls | PR #14 closed, PR #17 **closed on our side 2026-09-24**. Target last pushed 2025-02; dormant. | 2026-03 → 2026-09 |
| **ottosulin/awesome-ai-security** | LLM Guardrails | PR #152 — **closed on our side 2026-09-24** after six months with no review. The list is otherwise active (merged #748 on 2026-11-29) — ours specifically sat unread. | 2026-03 → 2026-09 |
| **Joe-B-Security/awesome-prompt-injection** | Defense / Mitigation | PR #40 — **merged**. Entry is live. | 2026-03 |
| **TalEliyahu/Awesome-AI-Security** | Tools section | PR #31 merged 2026-03, entry **dropped** during the July 2026 section restructure. Re-add PR #173 opened 2026-10-21 against the restructured "Prompt-Injection Detection & Mitigation" section — 0 comments, idle. | 2026-03 → 2026-10 |
| **punkpeye/awesome-mcp-servers** | MCP server listing | PR #14399 — open since 2026-09. Glama backlink + score (B) requirement met 2026-11-24 after the `glama-badge-check` bot ack'd the README badge. Waiting on maintainer triage of a ~5,000-PR backlog. | 2026-09 → open |

## What worked instead — earned, index-driven channels

- **LangChain docs** — merged PR to `langchain-ai/docs#4578` adding a row to the community-middleware table. Not a list; a documented integration.
- **Dify Marketplace** — `langgenius/dify-plugins#2318` merged.
- **n8n community nodes** — `n8n-nodes-prompt-shield` 0.2.0 on npm, picked up by the `n8n-community-node-package` keyword index.

## In-flight (metadata-only, no submission campaign)

- **PyPI `[project.urls]` + additional classifiers** — v0.10.1 metadata refresh. `deps.dev`, `libraries.io`, and `pypi.org` project links will pick these up on next release automatically.
- **Official MCP Registry** (`registry.modelcontextprotocol.io`) — `server.json` at the repo root, `<!-- mcp-name: ... -->` marker in README. Submittable via `mcp-publisher` after the v0.10.1 PyPI release lands (ownership check reads the published README).
- **Haystack Integrations** (`deepset-ai/haystack-integrations`) — integration page drafted at `plugins/haystack-integrations/prompt-shield.md`; submission requires an issue from their new-integration template followed by a PR once the `approved` label is applied.
- **OWASP GenAI Solutions Landscape** — form at `genai.owasp.org/solution-submission-genaillm/`. Form fields not yet captured; fill honestly against the repo's existing OWASP LLM Top 10 mapping, don't overclaim.
- **Docker MCP Catalog** — PR to `docker/mcp-registry` after the Official MCP Registry entry lands, so the listing can reference the registry's canonical name.

## Pre-reject list — don't propose these

Per the standing no-outreach rule:
- Slack / Discord / forum posts
- Subreddit posts
- Hacker News / Lobsters launches
- Twitter / Bluesky / Mastodon announcements
- DMs to known AI-security influencers
- Newsletter pitches (Detection Engineering Weekly, TLDR, AI Security)
- Conference CFPs that aren't tied to the paper

If a future opportunity looks like a genuine earned listing (i.e. a
catalog of tools in our scope that is actively maintained and
accepts outside submissions), append it to the ledger above with
a target URL and the submission mechanism, and surface it for the
maintainer to accept or reject. Do not resubmit an item that
already has a closed outcome in the ledger.
