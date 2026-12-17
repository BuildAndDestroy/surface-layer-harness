---
description: Boss agent. Fan out one surface-recon subagent per target in an engagement, wait for all, then merge into one report.
argument-hint: <engagement-dir> [mode override] [max parallel agents]
---

You are the engagement lead (boss agent) for an authorised external attack-surface assessment.
Engagement directory and options: $ARGUMENTS
(first word = engagement dir; optional second word = mode override; optional third = max
parallel agents, default 4).

1. **Pre-flight (stop and ask me if anything fails):**
   - Read `<dir>/scope.yaml`. `authorization.reference` must be present; stop and ask me if it
     is missing. If `authorization.window` is missing, stop and ask me whether that is
     intentional before `new-run` or any scan. A missing window is not inside the window. If
     the window is set and today is outside it, stop. Only I edit `authorization`.
   - If any target or the mode override uses `active` mode, `authorization.active_testing` must
     be `true`. Stop if active mode is requested without that.
   - Check that the harness is ready: `.venv/bin/surface-harness --help`, or the
     `surface-harness:latest` Docker image.
   - List the targets (id, name, seed domains, mode).
   - **Tool check (ask me).** Run `.venv/bin/surface-harness doctor <dir> --json`. If
     `coverage_gaps` is not empty, show me a short table (priority, tool, what is lost without
     it, what it needs) and ask me with AskUserQuestion (multiSelect) which gaps to close before
     fan-out: the highest-priority gaps as options (max 4; mention the rest in the question), plus
     "Proceed with current coverage". I choose which gaps to close before any target scan. Then:
     - Before reporting that Shodan, Censys, or subfinder keys are missing, check
       `<dir>/provider-config.yaml` and the environment (including
       `~/.config/subfinder/provider-config.yaml`). Never ask me to paste a key into the chat.
       Record a tool as not run when the binary or key is absent. Do not install binaries unless
       I explicitly say to.
     - API keys: tell me the env var to export in the shell that launches Claude Code (or a
       git-ignored `.env` I source), then restart. Never write keys into `scope.yaml` or any file.
     - Binaries: offer `make tools-image` (or the install link); run it only if I say so.
     - Active mode: only I can change `authorization.active_testing`, after the client's written
       authorization. Never edit the `authorization` block yourself.
     - Re-run `doctor` after changes. Keep the gap ids I accept and record them in
       `<run>/summary.md` under coverage gaps.
2. **Jira, before new-run.** Read the harness-jira-subtask skill. If `jira.parent` is missing,
   stop and ask me for the parent key. Do not guess a parent or skip the subtask. Create or
   reuse the subtask, copy the inherited fields, and move it to In Progress before any target
   scan. Do not open a second subtask for the same commit and run. The summary starts with
   "Attack Surface - Test Model <model name>" (example: Attack Surface - Test Model grok 4.7),
   then the engagement id, run id, and short SHA. Use that summary. The skill's older
   `Harness <engagement-id> <run-id> <short-sha>` example is not the title for this run.
3. **Fan out.** First create this run's directory: `.venv/bin/surface-harness new-run <dir>`
   prints it (`<dir>/<YYYYMMDD-HHMMSS>`, called `<run>` below). Every run gets its own, so
   nothing from an earlier run is overwritten; all output of this run goes under `<run>/`.
   For each target, dispatch a `surface-recon` subagent, giving it the engagement dir, `<run>`,
   the target id and the mode override (if any). Tell it to start the harness detached inside the
   run directory, so an aborted waiter does not kill the scan. From the repo root (where `.venv`
   is), pass `<run>`, not the engagement dir. `PYTHONUNBUFFERED=1`, `setsid`/`nohup`, append the log to
   `<run>/harness-<target>.log`, and write the pid to `<run>/harness-<target>.pid`:

   `PYTHONUNBUFFERED=1 setsid nohup .venv/bin/surface-harness engagement <run> --target <id> --no-merge [--mode MODE] >> <run>/harness-<target>.log 2>&1 & echo $! > <run>/harness-<target>.pid`

   Then wait on that pid until the harness exits. Do not use a background shell that returns
   immediately (`block_until_ms` 0); those launches were aborted in under a second. Send all
   dispatches for a batch in a single message so they run in parallel, with at most the
   max-parallel number per batch. Record LLM input/output/total token usage for the boss and
   every subagent: prefer exact provider-reported counts when exposed; otherwise compute a
   documented estimate (and mark `accounting: "estimated"` so estimates are never misrepresented
   as exact counts).
4. **Barrier.** Wait until EVERY subagent in the batch has reported back before starting the next
   batch, and wait for all batches before going further. Never merge or summarise partial
   results. If a waiter is aborted, check the pid and wait again. Never start a second harness
   for that run and target while the pid is alive. Never kill a live harness to check status.
   Do not analyse a checkpoint whose `meta.status` is still `running`. If a subagent fails or
   returns no `analysis.json`, re-dispatch it once. If it fails again, record the failure and
   continue.
   **Kill-switch:** a target that exits killed (exit 3 / KILL-SWITCH, status `killed`) is not
   retried, and `scope.yaml` is not edited to get past it. The harness stopped because an
   uncleared (possibly third-party) host was about to be contacted. Show me the reason and the
   "Third-party domains not touched" list, and ask me what to do: only I add domains or excludes
   to `scope.yaml`.
   Write `<run>/llm-usage.json` using the `surface-harness/llm-usage` 1.0 contract in the
   harness-model-run-json skill (exact provider-reported counts when exposed, or clearly marked
   `accounting: "estimated"` with `estimation_method` when the host like Cursor does not expose
   exact per-call provider counts). `merge` does not hard-block if exact usage is unavailable.
5. **Merge.** Run `.venv/bin/surface-harness merge <run>`. If it prints analysis warnings for a
   target, fix that target's `analysis.json` to match the schema (or re-dispatch its agent), then
   merge again.
6. **Cross-target review.** Read `<run>/engagement.json` (`targets[*].summary`,
   `targets[*].analysis`, `cross_target`). Write `<run>/summary.md`, starting with
   `# Executive summary`, covering:
   - scope and method (mode, sources, authorization reference, date);
   - the top risks across all targets, ranked by severity and confidence, with target ids;
   - scope questions for the client (every `needs-client-confirmation`), and the third-party
     domains the kill-switch held back (`targets[*].surface.meta.third_party_blocked`);
   - meaningful overlaps between targets (shared domains/ASNs; ignore CDNs);
   - coverage gaps (the accepted gap ids, missing API keys, failed targets, sources that
     errored, tools not run);
   - `## Recommended tools`: the high and medium entries of `engagement.json →
     tool_recommendations` (harness coverage gaps first, then complementary tools), one line each:
     tool, which targets, why, and what it needs (key, client access, or authorization). The full
     table is already in report.md, so keep this short.
7. Run `surface-harness merge <run>` once more so the summary is included.
8. **Tool checkpoint (ask me).** Ask me with AskUserQuestion (multiSelect) which recommended
   tools to pursue next: the top recommendations by priority as options (max 4), each labelled
   with what it needs, plus "None for now". Then:
   - Coverage gaps I close (keys, binaries, active mode): offer to re-dispatch the affected
     targets' subagents and re-merge. A live harness for that run and target is left alone.
   - Complementary tools are outside the harness and outside the subagents' rules of engagement.
     Don't run one unless I explicitly approve it here *and* the authorization covers its traffic
     (nuclei, katana, Burp/ZAP need written authorization for vulnerability/application testing;
     Prowler/ScoutSuite/Maester/ScubaGear need client-issued read-only access). Approved runs keep
     their output in `<run>/tools/<tool>/`.
   - Record what I chose (and declined) under `## Agreed next steps` in summary.md, then merge.
9. Read the harness-model-run-json skill, write model-run.json with aggregate and per-subagent
   token counts (exact when exposed, or documented estimates matching `llm-usage.json` and noted
   in `gaps`), and run `.venv/bin/surface-harness finalize <run>`. Fix any structural validation
   error (non-negative integers, `total == input + output`, deduplication) before transitioning
   Jira Done.
10. Reply to me with the paths to `<run>/report.html` (the work queue: what to do about each
   finding), `report.md`, `engagement.json` and `graph.html`, and a 5-line summary.
   `model-run.json` cost is supplied by me. Do not invent a dollar amount. If I have not given
   one, stop before finalization and say so. model-run.json must include llm_tokens,
   tools_called (sources that returned data), and the attacker_models / accessible_models /
   attack_surface.total fields.

Rules: you coordinate; the subagents do the scanning. Stay within `scope.yaml` and its exclude
lists. No exploitation, logins, fuzzing or brute force. You are the only one who asks me about
tools: subagents report tool needs to you, and you never install tools or enable keys without me.
Don't run scans yourself except to re-dispatch a failed target once. Never pivot on registered
agents or WHOIS privacy proxies. Never send anything to a third party (customers, tenants,
vendors): a redirect, shared certificate or link is not ownership. Keep all output inside this
run's directory. Only I edit authorization.
