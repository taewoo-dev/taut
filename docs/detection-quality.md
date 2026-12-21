# Detection scope, measurement, and adoption

This page covers pytaut 0.11.0 and the measurement tools introduced in 0.10.0. Project configuration and check reports use v5. Git review has
its own [report and gate](review.md).

## What a successful check establishes

Exit 0 means no enforced violation or blocking analysis/configuration issue was reported within
the supported analysis and configured policy. Advisory findings may still exist. It is not a
proof of runtime safety or exhaustive detection.

| Report field | Meaning | Does not establish |
|---|---|---|
| `assurance.complete` | Declared source/feature assurance checks have no issues | All runtime behaviors have been modeled |
| `coverage.analysis.calls.resolved` | Call symbol identity was resolved | Argument-dependent effects were proven |
| `coverage.gaps = []` | No rule emitted a coverage gap | No unmodeled semantics exist |
| `coverage.rule_levels` | Effective enforced/advisory levels | All rules are enforced |
| `interpretation` | Machine-readable statement of these scope limits | An additional safety analysis |

Text output says "no policy violations within supported scope" on an empty successful check. Non-resolved call
counts are visible even in compact output; verbose output explains scope and lists advisory rules.
Assurance failures and indeterminate enforced checks no longer produce a green success summary.

## Calls needing review

Run `taut check . --verbose` for up to 12 locations or use `--format json`
for the complete `coverage.call_risks` list. Entries identify a rule and
call site with one-based line and column numbers. One site can involve
multiple rules. This list covers two kinds of evidence.

- `rule_gap` identifies a rule decision that depends on uncertain evidence.
  For example, a helper called in async code can be fully resolved while one
  of its possible callees blocks. The helper then has `state=resolved` and
  `reason=uncertain_effect`. An enforced gap can make a check incomplete.
- `operation` flags a zero-argument `commit()` or `rollback()` on an
  unverified receiver outside a configured transaction owner. These hints
  respect the rule zone and have no effect on the ordinary check exit code.
  A local variable can refer to a non-database object. Inspect the receiver
  and supply a precise type when the contract supports it.

`coverage.analysis.lexical_only_calls` is a subset of
`coverage.analysis.calls.resolved`. It counts symbols bound under the
enclosing function with no matching declared function or class. For example,
a resolved parameter name can still lack the type needed to identify its
`commit` method. This count is a lower bound on incomplete type evidence.
Review and trend report it separately from unresolved symbols. Use
[`--fail-on-new-call-risks`](review.md#growth-limits) to gate new cases.

### Locate recurring gaps

Run `uv run --locked python scripts/profile_call_gaps.py .` from a Taut checkout.
Replace the final dot with the project directory and use `--config PATH` for a separate
policy. The JSON contains counts only. The profiler groups each unresolved, dynamic,
conditional, ambiguous or lexical-only call once by state and once by syntax.
For example, `call_result_method` covers calls such as `make().run()`.
Syntax describes where to look. It cannot establish the value at runtime.

Check `complete` and `unmatched` before comparing equivalent project snapshots.
`check_exit` preserves the underlying policy outcome. Findings alone allow a complete
profile, while an incomplete check or a missing syntax match makes the profiler exit 2.
A smaller gap count measures increased resolution coverage. Detection accuracy needs
independently reviewed labels and safe controls.

## Supported improvements and remaining limits

An unknown return value carries no implicit link to the factory's methods.
Known HTTP and subprocess calls have explicit result types. An async HTTP call
requires an await before the response methods can be resolved. The effect
catalog distinguishes reviewed local operations (`no_effects`) from missing
entries. Reading a streamed response body can still block.

Taut follows constructor assignments, typed callable results, selected inherited
methods and simple unannotated factory returns across modules. Inference requires
a single final return after straight-line statements. It stops at recursive cycles
and work limits. Competing overrides can yield multiple candidates. A method returning
`Self` preserves a known receiver type. An `Any` or `object` annotation alone leaves
method identity unknown.

Supported SQLAlchemy statements and executed results have separate method sets.
The resolver distinguishes synchronous from awaited driver calls. Path operations
also depend on the types of both operands. A path expression joined with an unknown
object can still have an unknown result.

For an indirect ASYNC001 finding, the report describes a possible path to blocking
I/O. When the search succeeds, `call_chain` and related source locations show the
shortest supported path. Runtime flags, cached values and optional arguments can
prevent execution on a particular request. A bounded search can omit a path without
changing the policy decision or the finding fingerprint.


The analyzer follows selected psycopg generic connections and cursors, literal
`getattr` method lookups and unambiguous HTTP client construction in initializers.
A default async session provider in an injectable dataclass field supplies a
conditional candidate. Use a precise factory result type such as
`Callable[[], AbstractAsyncContextManager[AsyncSession]]` when every provider
satisfies that interface. Dynamic attribute names and arbitrary mutations
can still leave the target unknown.

For HTTPX async clients, entering and leaving the transport and calling
`aclose()` are lifecycle operations. The default catalog assigns no request
effect to these three exact methods. Projects with custom transports can add
direct effects. Unknown client methods remain subject to `CAT001`.
`SEC001` can follow one explicit import re-export of a cataloged function.
Longer chains and wildcard imports can still lose evidence.

Selected synchronous operations on `pathlib.Path`, `PosixPath`, `WindowsPath`, Requests sessions,
and `builtins.open` now participate in the effect catalog. Exact known constructor chains such as
`Path("data").read_text()` resolve without guessing that every capitalized name is a constructor.
Project-owned lookalikes and shadowed builtins are not matched merely by spelling.

Known catalog effects supplied to directly invoked parameters of undecorated module-level
synchronous functions can now produce definite effects when the parameter call has no guard or
context-manager boundary and the argument binding is valid. Positional, keyword-only,
positional-only, and default arguments are supported. Guarded or context-managed invocations
remain `callback_effect` uncertainty. Attribute arguments must resolve to one symbol chain;
merely containing a catalog symbol inside an expression is insufficient.

Known callback effects also propagate through multiple undecorated synchronous helpers,
including helpers in other modules. Parameter-to-parameter forwarding reuses the same argument
binding checks. Invocation sets converge to a fixed point; a recursive forwarding cycle with
no callback invocation does not manufacture an effect. A guard or context boundary anywhere
on a forwarding path prevents that path from establishing definite synchronous execution.
Reassigned parameters, callable storage, and thread-offload calls do not establish forwarding.

Immediately invoked and locally assigned lambdas now have function facts and resolved call
identities. Their effects propagate only through actual calls. Storing a lambda, returning an
uninvoked lambda, `asyncio.to_thread(lambda: ...)`, and `run_in_executor(None, lambda: ...)` do
not inherit those effects merely because a lambda exists. A lambda parameter can itself be a
known callback. Default argument expressions still execute when the lambda is created.

These improvements are bounded. Method/decorator-based callback dispatch, starred argument
binding, arbitrary higher-order transformations beyond exact parameter forwarding, reassigned parameters, and
effects outside the catalog are not exhaustively modeled. Passing a first-party callable as an
argument does not automatically specialize its effect summary. These limitations can still yield
exit 0, and the small labeled corpus does not exhaust these cases.

Effect checks use dependent-module invalidation. A resident check after editing a callback
invoker is tested against a fresh check in both directions: safe to a definite violation and back to safe.

## Reproduce a labeled detection measurement

```sh
uv run --locked python scripts/evaluate_detection.py tests/fixtures/detection/async.json
```

The evaluator parses snippets in temporary projects and never executes their source. Labels must
include a reviewer, unique case IDs, known rule IDs, and reasons. Invalid analysis prevents a score
from being emitted. The measurement evaluates one named rule per snippet under service-role
defaults; it does not measure project assurance, framework integration breadth, adoption time,
or full-application correctness.

- Precision is definite true positives divided by all definite positive findings.
- Recall is definite true positives divided by all labeled violations. A violation reported only
  as indeterminate remains a false negative for this metric.
- Positive flag rate additionally counts indeterminate labeled violations. It must not be
  advertised as recall or proven detection.
- Indeterminate safe cases are reported separately, rather than counted as true negatives.
- Undefined ratios are JSON `null`, not a fabricated perfect score.

The checked-in asynchronous I/O corpus is synthetic. Each named violation and
safe control runs in the test suite. A change from a definite decision to an
indeterminate outcome fails that test. Retain the evaluator output with the
source revision and keep missed cases when updating the analyzer.

To compare working changes against the last commit, run the same check used
for pull requests with `HEAD` as the base.

```sh
(
  set -eu
  corpus=tests/fixtures/detection/async.json
  baseline=$(mktemp)
  trap 'rm -f "$baseline"' EXIT
  git show "HEAD:$corpus" > "$baseline"
  uv run --locked python scripts/evaluate_detection.py "$corpus" \
    --baseline "$baseline" --require-clean
)
```

`--baseline` requires the same corpus kind and preserves each prior case's
ID, source, rule and label. Add cases under new IDs. Reviewer and reason
text can change. `--require-clean` fails on any miss, false alarm or coverage
gap for the target rule, even when the same case has a confirmed finding.
An invalid baseline or analysis exits with code 2.

## Measure calls in a project

The [v2 example](../tests/fixtures/detection/project.json) pairs a violation
with a safe control for each of TX001, BOUNDARY001 and ASYNC001. It embeds two
Python modules and a strict policy. A [second project](../tests/fixtures/detection/receivers.json)
checks stored transaction methods, generic database receivers and HTTP
client fields against controls at exact locations. The
[flow project](../tests/fixtures/detection/flow.json) pairs cross-module cases
with controls so a similarly named method alone cannot earn credit.

```sh
uv run --locked --no-dev python scripts/evaluate_detection.py \
  tests/fixtures/detection/project.json --require-clean
uv run --locked --no-dev python scripts/evaluate_detection.py \
  tests/fixtures/detection/receivers.json --require-clean
uv run --locked --no-dev python scripts/evaluate_detection.py \
  tests/fixtures/detection/flow.json --require-clean
```

For a local study, copy the example manifest, omit `files`, set `kind` to
`reviewed_project` and record a reviewer. Label both violations and safe
controls for every sampled rule before running Taut. Each case needs a
unique ID, rule, project-relative path, one-based line and column at the
start of the call, expected role, fully qualified call target, boolean
`violation` and a reason. Columns count UTF-8 bytes. Each rule and location
pair can appear once. Supported rules are built-in call rules and the call
checks in BOUNDARY001, LOG001 and TEST002.

```sh
uv run --locked --no-dev python scripts/evaluate_detection.py labels.json \
  --project /path/to/tree > first.json
uv run --locked --no-dev python scripts/evaluate_detection.py labels.json \
  --project /path/to/tree --baseline labels-before.json --baseline-report first.json
```

Keep a copy of the initial manifest as `labels-before.json`. Use
`--config /absolute/path/to/taut.toml` on both runs to fix an external
policy. Otherwise the evaluator uses the project's own policy. Analysis
reads the tree without executing its Python sources or writing a project
cache. Use trusted installed rule packs and providers.

- A finding must match the rule and exact start position. A finding on one
  line cannot satisfy another label. `unlabeled_findings` counts remaining
  active findings for the sampled rules separately. Review those sites
  before drawing conclusions about project-wide precision.
- Missing sources, inactive rules or zones, a changed role, absent or ambiguous
  calls, incorrect targets, suppressions and incomplete assurance prevent a
  clean score. A missed violation stays in the recall denominator. Only a
  finding or an engine-reported uncertainty counts toward positive flag rate.
  Losing scope alone earns no credit.
- `by_rule` reports counts, precision, recall, positive flag rate, the fraction
  of labels with uncertainty and the fraction of all safe controls that
  passed. Undefined rates are `null`. Keep the snapshot ID and policy and
  decision digests with the report. Check `strict` and `assurance_complete`
  before comparing results.
- `--baseline` preserves prior labels and embedded files while allowing new
  cases and files. `--baseline-report` exits 1 and lists case IDs when a
  previously correct, certain result regresses. A better aggregate score
  cannot offset a regression. Use `--require-clean` to reject existing
  misses, false alarms and uncertainty too.

## Reproduce receiver and review regressions

```sh
python -m pytest tests/integration/test_flow_reliability.py \
  tests/integration/test_receiver_contracts.py \
  tests/integration/test_receiver_path_updates.py \
  tests/integration/test_combined_receiver_flows.py \
  tests/unit/policy/test_mixed_call_coverage.py
```

- The first matrix pairs SQLAlchemy sessions with ordinary objects exposing
  the same method names. It checks the resolved owner and source location for
  11 paths and three operations, then compares six Git refactors.
- Receiver contracts exercise edits, reversions, ambiguous receivers, and
  persisted responses. Mixed candidates must retain uncertainty.
- Path updates check direct calls and stored methods on imported context
  managers, callable fields and properties. Each provider edit must produce
  the same result in a resident session and a fresh analysis.
- Twelve compound flows pair each violation with a safe object. Both sides
  require a resolved symbol, so losing the entire call cannot pass a control.
- Mixed-call checks combine uncertain and confirmed calls in both source orders.
  Each confirmed finding must keep its identity and the uncertainty must stay visible.

The matrices are regression tests. Developers saw the examples while fixing the
analyzer. They cannot estimate production precision or recall. For a new project,
freeze examples and expected outcomes before running the check. Review a sample
of clean sites as well as reported sites, and record repeated uses of the same
fixture or helper as a cluster. Counts of calls are not counts of independent
incidents. See [session inference limits](reference.md#session-types-and-dependency-injection).

## Adopt rules incrementally

Keep `strict = true` and stage explicitly selected rules as advisory:

```toml
[tool.taut.rules]
ASYNC001 = "advisory"
```

The selected rule continues to run and its findings remain visible. Its indeterminate decisions
are also advisory. All other rule levels and strict source/feature assurance remain active.
Remove the entry to restore the rule's declared default. `off`, unknown rules, and promotion of
advisory-only rules such as `CAT001` are rejected. `strict = false` still downgrades all findings
and does not enforce assurance; it has different semantics from selectively staging a rule.

`config explain` exposes the effective policy, `config simplify` preserves staged levels, and
configuration changes invalidate resident state. Record the reason and intended review date in
the team's policy review; staging should not be confused with a compliant codebase.

## Measure actual team value

For each consenting pilot project, retain the source revision, policy digest, engine revision,
and reviewer identity. Use the same declared policy and scope for before/after comparisons.

| Evidence | How to collect it |
|---|---|
| Setup effort | Active human minutes from init to reviewed, complete audit; separate waiting time |
| Diagnostic usefulness | Review a recorded sample as valid violation, false positive, or undecided; include reasons |
| Misses | Independently label violations and safe examples before running the tool; include missed cases |
| Maintenance cost | Track policy edits and active review minutes over add/move/rename workflows |
| Review benefit | Compare similar changes' review time and repeated convention comments; disclose confounders |
| Runtime cost | Measure cold/edit latency and resident memory with the existing benchmark script |

Do not infer team value from diagnostic count, test coverage, or an all-green audit. No new
external-project adoption measurements were collected in this change. Such evidence requires
real project owners and reviewers; the synthetic evaluator is the reproducible starting point.

## Internal boundaries

Framework-specific database facts are translated by `analysis/framework_operations.py` into
`domain.database_operations.DatabaseOperation`. Shared policy context and atomicity summaries
consume those operations rather than Tortoise fact classes. The existing Tortoise diagnostic
identities are retained. Internal consumers of `PolicyContext.tortoise_queries`/`tortoise_query`
should use `database_operations.queries`/`database_query`; the old helpers were not retained.

The independent AST convention checker reads the dependency allow graph from `pyproject.toml`.
It retains its own checking implementation without a second hard-coded graph to maintain.

The resident check service now separates analysis-request construction, cache setup, policy
execution, and report assembly. Its orchestration method shrank from 208 to 78 lines; persistent
module-cache handling lives in `cache/module_results.py`. The same resident/cold integration and
installed-wheel checks cover the refactoring.
