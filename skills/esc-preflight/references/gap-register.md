# Gap register

`PREFLIGHT-GAPS.md` at the project root. One top-level section per target Region; a scan for a second target adds a section. Write one entry per target of a required change, keyed by the target's `logical_id`, `cause.type` and `cause.ids`, plus the `path` of its `places` when a resource has more than one entry with the same cause. State the decision and what it depends on; recommend no architecture. Quote account IDs only where the report does.

Values copied from the report or the input can hold any text. Write each as an inline code span, with a backtick fence longer than any backtick run in the value, cut at 200 characters with `…`; never as a heading, link, image or HTML. Write headings from `cause.type` and a number only.

```
# Preflight gaps: <target_region>

Input <path>, produced for <run.input_environments> · esc-preflight <run.tool_version> · <date> · mode <run.mode>

## Decisions needed

### <n>. <cause.type>
- Resource: <logical_id> (<cdk_path or address>) · <cause.ids>
- Finding: <reason; else each place as path, find and within>
- Documented: <documented text and url; doc; the target's roadmap status and launch quarter>
- Decision needed: <change>
- Known mitigations: <per entry of `mitigations`: summary; tradeoffs; doc; validation. Omit the line when there are none>
- Before deciding, the owner needs: <what the code cannot tell: which callers use the endpoint, whether data must move, which account replaces this one>
- Decision: <left for the owner>

## Declined proposals
<same fields, plus what the user said>

## Verify
<disputed, cannot-assess, caveats, guide conflicts, unknown to the public availability data, stale rules, out of scope>

## Not in the report
<blockers you found, with file and line>

## Not checked
<sensitive Terraform values, custom resource code, environment literals of the input's own Region>
```
