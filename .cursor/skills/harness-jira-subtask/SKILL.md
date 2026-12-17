---
name: harness-jira-subtask
description: >-
  Open one Jira subtask per surface-harness run for the current commit, copy
  assignee, labels, dates, and the parent story's custom fields, move it to In
  Progress before the harness runs, and move it to Done after the run finishes.
  Use when starting or finishing a harness engagement run, creating the run's
  Jira subtask, or transitioning that subtask.
---

# Harness run Jira subtask

One Sub-task per harness run, tied to the git commit that run is for. Create it and move it to In Progress before `surface-harness engagement` (or `merge` of a run that has not been tracked yet). Move it to Done only after that run has `report.md`, `model-run.json`, and `finalized.json`.

The JSON file is written by the `harness-model-run-json` skill. Do not scan from this skill.

## Parent

Use the parent story the user named. If they did not, use `jira.parent` in the engagement `scope.yaml` (example: `PROJ-100`). If neither is set, stop and ask. Do not guess a story.

Read the parent first (`getJiraIssue`, view `full`). Copy its values. Field ids and option ids differ per Jira site. Use the ids on this parent. Do not reuse option ids from a different issue, and do not hardcode custom-field ids from another site.

| Parent field | How to address it | Shape to send |
|--------------|-------------------|---------------|
| Assignee | `assignee` | `{"accountId": "<parent accountId>"}` |
| Labels | `labels` | The parent's full label array. Set, do not append |
| Due date | `duedate` | `YYYY-MM-DD` from the parent |
| Start date and other custom fields | The field id shown on the parent | The same shape the parent uses (`YYYY-MM-DD`, `{"id": "<option id>"}`, or an array of those) |

If the parent itself has no value for a field, leave that subtask field unset and say so.

**Some custom fields are dropped on create.** Read the created issue and PUT any parent field that did not stick.

## One subtask for this commit

Commit identity: `git rev-parse HEAD` and `git log -1 --format=%s` in this repo. The run id is the dated directory (`YYYYMMDD-HHMMSS`) once `surface-harness new-run` has printed it. Before the directory exists, key the search on the full SHA only, then put the run id in the summary as soon as it exists.

Search the parent's subtasks for that SHA (`summary ~ "<sha>"` or the description). If one exists, update it. Do not create a second subtask for the same commit and run.

- Issue type: the project's Sub-task type. Resolve it by name on that project. Do not assume an issue-type id from another project.
- Summary: `Attack Surface - Test Model <model name> <engagement-id> <run-id> <short-sha>`
  Example: `Attack Surface - Test Model grok 4.7 acme-2026q4 20261202-160000 a1b2c3d`
- Description: full SHA, commit subject, engagement directory, `model` from `scope.yaml`.

Set the inherited fields on create, then PUT any the create call ignored.

## Before the harness

Transition to **In Progress**. Resolve the transition by name (`to.name` or transition `name`). A status id is not a transition id. If several transitions share a name, use the one whose destination is In Progress.

Comment: `Harness run started: <full-sha> <engagement-dir>`. Skip if that SHA is already commented.

Stop in **In Progress**. Run the harness only after this transition succeeds. Do not move to Done in this step.

## After the harness

Move to **Done** only when all three files exist for this run:

- `<run>/report.md`
- `<run>/model-run.json` (write it with the `harness-model-run-json` skill first)
- `<run>/finalized.json` (produced by `surface-harness finalize <run>`, recording `"llm_usage": "validated-exact"` or `"estimated"`)

Existence of `model-run.json` alone is insufficient; `surface-harness finalize <run>` must succeed and write `finalized.json`. Exact provider-reported counts are preferred when exposed, and documented estimates are accepted when the host (such as Cursor) does not expose exact provider token counts.

Resolve the Done transition by name. Do not fill optional screen fields. Do not send a status id as the transition id.

Comment: `Harness run finished: <run>/report.md <run>/model-run.json`.

If the harness did not produce those files, leave the subtask In Progress and say why.

## Calling Jira

Use the connected Jira tools: `getJiraIssue`, `searchJiraIssuesUsingJql`, `createJiraIssue`, `editJiraIssue`, `transitionJiraIssue`, `addOrEditJiraIssueComment`. Pass the site cloud id beside the tool arguments, from the session's accessible resources if this session has no site context. `editJiraIssue` replaces array fields, so send the full label list and the full value of every multi-select field you copy.

## Checklist

```
- [ ] Parent is named by the user or scope.yaml jira.parent (example: PROJ-100)
- [ ] Read the parent; copy assignee, labels, dates, and custom fields using this parent's ids
- [ ] Reuse the subtask for this SHA and run if it already exists
- [ ] PUT any custom field the create call dropped
- [ ] Transition by name to In Progress
- [ ] Comment the commit SHA
- [ ] Run the harness only after In Progress
- [ ] model-run.json and report.md exist
- [ ] `surface-harness finalize <run>` succeeded and finalized.json exists
- [ ] Transition by name to Done
```
