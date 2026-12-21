# Reviewing changes with Taut

Taut 0.11.0 adds `taut review`. Use one installed engine for both
revisions so an engine upgrade cannot masquerade as a change in the project.
Run these commands from a source checkout with its development environment active.

```bash
taut review . --base HEAD
taut review . --base "$(git merge-base origin/main HEAD)" --head HEAD --format markdown
taut review /path/to/project --base HEAD~1 --head HEAD --format json
```

Git must have the requested commits locally. Each ref selects its exact tree.
Omit `--head` to include uncommitted changes and untracked files seen by normal
source discovery. Use two commits for reproducible CI runs. Review reads regular
Python, stub and TOML blobs in temporary directories and leaves the checkout,
index and Taut cache alone. Historical source symlinks and policy inheritance
outside the repository are unsupported. Use trusted installed providers and packs.

A relative `--config taut.toml` selects a policy in each tree. An absolute
`--config /path/to/policy.toml` deliberately fixes one policy for both runs.
Omit the option for normal configuration or explicit workspace discovery.

## What changed

Taut runs the old and new trees under their respective policies. When policy
changes, it also checks the new code under the old policy. For example, raising
a file limit from 700 to 1,000 lines can hide an 800-line file. Review shows
the change in the limit, the affected file and a blocking policy result even
when a standalone check of the new tree passes.

- `introduced` and `existing` partition active findings on the new tree.
  Matching uses path, enclosing symbol, rule, level and message. For forbidden
  calls, the boundary, role and resolved target survive alias changes. Moving lines
  preserves a finding. A second occurrence counts separately. Renaming a file
  or function can cause a new match failure. A file already over its size
  limit counts as a new violation only when it grows.
- `resolved` lists findings removed under the previous policy in comparable
  code. `retired` separates deleted or moved files, missing functions or classes,
  and changes in role or zone. Locations in these groups refer to the base.
- `unverified` flags a disappearing call finding when its enclosing function,
  class or module gains an unresolved, ambiguous, conditional, dynamic or
  untyped local call. This takes precedence over retirement after a role or
  zone change. For example, replacing a known rollback with `proxy.rollback()`
  on an untyped parameter can hide TX001.
- If that owner disappears, Taut also checks other owners for a newly
  uncertain call with the same operation name, using both the original spelling
  and the resolved target. This can catch a renamed or moved function.
  A coincidental name match or an unrelated uncertain call within the original
  owner can trigger review. Unchanged calls elsewhere do not count. A wrapper
  that also renames the operation can escape this check.
- `policy_hidden` and `policy_added` show the effect of the policy
  on the same new code. These views can overlap with active findings.
  `newly_ignored` lists new approvals or inline suppressions that affected findings.
- Scope distinguishes additions, deletions, lost files and role changes.
  A move to a new excluded path with matching Python syntax counts as lost
  coverage, even after typical layout or comment changes. Taut limits reads of
  excluded files. More substantial edits may appear as a deletion and a new outside
  file. Review includes new paths outside analysis, even declared exclusions.
  At workspace level, `new_unowned` lists new Python files outside all
  declared members. That condition blocks review with exit 2 and preserves
  the findings for members that could be checked.
- `unresolved_calls` counts every call without a unique resolved target,
  including conditional, ambiguous and dynamic calls. The counts in each
  summary match the compact output of `taut check`.
- Dependency counts track distinct internal module pairs by role. The Markdown
  view includes a graph. Function growth is advisory by default when a changed function
  grows beyond 100 lines or increases to 10 or more branches. Nested definitions
  are measured separately. These indicators help select code for human review.

A failure to fully apply the old policy to new code is flagged in
`head_with_base_policy`. This can happen when a new module needs a new role.
Taut withholds `resolved` and `retired` if any run exits with code 2. If only
that comparison is incomplete, Taut still checks the two actual revisions
for lost call evidence. Inspect the comparison issues before interpreting changes.

## Growth limits

Enable the limits appropriate for a project. Each one compares individual
functions or modules with the base. Improvements elsewhere cannot offset
a regression.

```bash
taut review . --base HEAD --fail-on-resolution-loss --fail-on-new-call-risks \
  --fail-on-complexity --max-fan-out 12
```

- `--fail-on-resolution-loss` blocks when the number of identified targets
  drops and the number of opaque calls rises for the same written call in
  the same file and enclosing symbol. This works without a previous violation.
  Merely resolving a name to a local variable gives insufficient evidence.
  JSON includes the count and one current opaque line in `resolution_losses`.
  Repeated calls cannot always be matched individually. Renaming a variable
  or function can break the match. The separate rule for unverified removals
  still applies to previous findings.
- `--fail-on-new-call-risks` blocks additional
  [calls needing review](detection-quality.md#calls-needing-review), including
  new untyped transaction completions in non-owner roles. The JSON field
  `new_call_risks` lists each increase by file, owner, role, rule, displayed
  call, resolution state, evidence, reason and candidates. Moving a line
  alone does not count. Renaming a function or changing candidates can count.
  Repeated identical calls are compared by count. The listed location is
  a current example when it is impossible to distinguish the occurrences.
  An incomplete enforced check still exits 2 independently of this flag.
- `--fail-on-complexity` blocks an increase past 100 physical lines or to 10
  or more branches. Functions are matched by path and qualified name. Nested
  definitions are measured separately. Branches include loops, conditionals,
  exception handlers and match cases. A function with 12 branches may keep 12
  or shrink without being blocked by its branch count.
- `--max-fan-out N` blocks a file that increases the number of distinct
  internal modules it imports above N. Imports of the file itself, repeated
  imports and external dependencies do not add to the count. The JSON
  `fan_out_growth` list includes added paths. Choose N for the project.
  The value 12 in the example is illustrative.

New files and functions start at zero. Renaming a file can cause it to
appear new. Without a limit, the corresponding section remains advisory.
The JSON `growth_policy` field records the selected limits.

## Historical trends

```bash
taut trend . --months 6 --worktree
taut trend . --ref v0.9.0 --ref v0.10.0 --ref HEAD --format json
```

By default, Taut selects the first commit it encounters in each of the latest
six active UTC months while walking HEAD’s first-parent history. Sampling uses committer
timestamps. Months with no commits have no sample. A shallow clone requires
explicit `--ref` values. Repeated refs are evaluated in the supplied order.
`--worktree` appends the current checkout. Relative and absolute policy
paths behave as in `review`.

Each revision uses the same installed engine. Taut reads one Git tree at
a time and does not maintain a separate history database. The JSON report
records the commit, snapshot and policy digests, findings by rule, call
counts (including `lexical_only_calls` and `call_risks_by_rule`), used
suppressions, distinct internal module edges, maximum fan-out
and the number of functions over the review limits. Excess lines and
branches are summed above 100 and 9 respectively.

Check `policy_changed`, `lost_sources`, `removed_members` and `unowned` before
comparing counts. Use `review` for a detailed comparison of a pair of
revisions. A missing configuration or incompatible schema creates an
incomplete sample. Taut keeps later samples but stops comparing across the
gap. Exit 0 indicates that measurements completed. Active violations are
included in each sample. Exit 2 signals a missing or incomplete measurement.
Use `check` or `review` for enforcement.

## CI behavior

| Exit | Meaning |
| --- | --- |
| 0 | Both actual revision checks completed and the selected gate passed. Existing violations can remain under the default gate. |
| 1 | A new, hidden or downgraded enforced finding, unverified removal of an enforced call finding, lost source, removed workspace member or stricter gate condition blocked review. |
| 2 | An actual revision check was incomplete, a new Python file was outside all workspace members, or Git or configuration failed. |

Both `--fail-on new` (the default) and `--fail-on all` block unverified removal
of an enforced call finding, even when the new tree passes `taut check`.
`--fail-on all` also blocks existing enforced findings.

Add `--fail-on-weakening` to block new suppressions, unverified advisory
removals and recognized policy relaxations even without affected findings.
For example, approving a transaction boundary decorator can relax enforcement
before any function uses it. Replacing entries in a list of forbidden calls
can both tighten and relax policy. Such mixed changes (`impact=changed`,
`weakening=partial`) also block this gate. Other unranked changes need human review.

For previously analyzed paths, `coverage.zones.*` compares built-in rules
that apply by zone. `coverage.roles.*` compares recognized role checks, exemptions and
file limits. Reassigning a file to a transaction owner can remove a check
even if the file has no violations. Adding a role for a new file alone
does not count as a reassignment.

Adding a directory to `test_root_paths` normally relaxes TEST001. Taut treats
a pure addition as scope expansion only when each new directory has a
`conftest.py` newly analyzed under the new policy, outside every previous
source root, and neither policy uses `force_include`. A previous source root
of `.` covers the whole tree, so this exception cannot apply.

For a GitHub pull request job with the merge commit checked out, fetch the base
parent too (checkout depth at least two). After installing a version with
review support, publish the report to the job summary.

```yaml
- name: Review architecture changes
  if: github.event_name == 'pull_request'
  env:
    BASE_SHA: ${{ github.event.pull_request.base.sha }}
  run: |
    taut review . --base "$BASE_SHA" --head "$GITHUB_SHA" \
      --fail-on all --fail-on-weakening --fail-on-resolution-loss --fail-on-complexity \
      --fail-on-new-call-risks --format markdown >> "$GITHUB_STEP_SUMMARY"
```

Keep tests and the regular full check in CI. Require the job in repository
settings to enforce it on merge. Text and Markdown show up to 12 entries per
section. Larger finding sections also report counts by rule and distinct file
before limiting examples. JSON uses a separate `kind=review`, `schema_version=1` report with
the engine version, commit IDs, policy digests, analysis counts and every grouped
location (one-based). Invalid inputs return a JSON error with exit code 2.
