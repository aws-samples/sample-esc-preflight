# Gap register

`PREFLIGHT-GAPS.md` at the project root. One top-level section per target Region; a scan for a second target adds a section. Write one entry per target of a required change, keyed by the target's finding `id` (`PF-` and 8 hex digits), and name the input it is in. State the decision and what it depends on; recommend no architecture. Quote account IDs only where the report does.

Values copied from the report or the input can hold any text. Write each as an inline code span, with a backtick fence longer than any backtick run in the value, cut at 200 characters with `…`; never as a heading, link, image or HTML. Write headings from a number, `cause.type` and the finding `id` only. Only the owner moves an entry to `## Accepted`; `esc-preflight scan --accept` reads the ids of that section alone.

```
# Preflight gaps: <target_region>

Inputs <inputs[].path, with environments> · esc-preflight <run.tool_version> · <date> · mode <run.mode>

## Decisions needed

### <n>. <cause.type> · <id>
- Resource: <logical_id> (<cdk_path or address>) in <inputs[input].path>, <location file and line> · <cause.ids>
- Finding: <reason; else each place as path, find and within>
- Documented: <documented text and url; doc; the target's roadmap status and launch quarter>
- Decision needed: <change>
- Known mitigations: <per entry of `mitigations`: summary; tradeoffs; doc; validation. Omit the line when there are none>
- Before deciding, the owner needs: <what the code cannot tell: which callers use the endpoint, whether data must move, which account replaces this one>
- Decision: <left for the owner>

## Accepted
<entries the owner accepted, moved here unchanged by the owner>

## Proposals applied
<file and what changed, for proposals applied without a person to ask>

## Declined proposals
<same fields, plus what the user said>

## Verify
<disputed, cannot-assess, caveats, guide conflicts, unknown to the public availability data, stale rules, out of scope>

## Not in the report
<blockers you found, with file and line>

## Not checked
<inputs that could not be produced, one list item each, written as - `<path>`: <reason>; sensitive Terraform values, custom resource code, environment literals of the input's own Region>
```
