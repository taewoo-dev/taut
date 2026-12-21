# Changelog

## 0.11.0

- Recheck callers when a possible override changes or when the dependency is
  imported only for type checking. Preserve typed session ownership checks
  and recognize synchronous cursor execution through psycopg connections.

- Follow cross-module factories, injected fields, typed callables and supported
  inherited methods. Keep opaque receivers unresolved and preserve competing targets.
- Honor declared context manager item types for session providers. Track SQLAlchemy
  result chains, synchronous psycopg operations and typed path expressions.
- Show the path to blocking I/O for indirect ASYNC001 findings when available.
  Add a source-free call gap profile and labeled flow regression cases.

- Track policy gaps at the affected calls, including possible effects through
  helpers. Report untyped transaction completions separately from violations.
  Add `--fail-on-new-call-risks` to review and enable it in pull request CI.
- Report local binding counts in check, review and trend. Follow typed psycopg
  receivers, stored literal attribute lookups, HTTP client fields and injectable
  dataclass factory defaults. Distinguish HTTPX transport setup and shutdown
  from outgoing requests. Follow explicit one-step security function re-exports.

- Add `taut trend` for monthly and explicitly selected Git snapshots, with
  per-rule findings, function complexity, imports, coverage and policy changes.
- Add optional review limits for call resolution loss, function growth and
  internal import fan-out. Check resolution loss and complexity in pull request CI.
- Publish incremental module changes only after assembly succeeds. Reverting a
  failed edit and changing a different module now matches a fresh analysis.
- Follow typed collection elements, literal containers, text transformations
  and explicitly initialized inherited fields. Preserve uncertainty for
  shadowed builtins and ambiguous receivers.
- Evaluate labeled call sites in multi-file projects. Track safe controls,
  uncertainty and regressions against a prior report per rule.

- Resolve stored methods through imported context managers, typed factory
  aliases and nested properties. Track shadowing of Python builtins and
  preserve receiver types for supported `dataclasses.replace` calls.
- Check for lost call evidence after moves, renames and role changes.
  Protect the labeled detection corpus against removals and changed labels
  in pull requests. Check every case for misses, false alarms and uncertainty.
- Keep the console client lightweight for required daemon checks. Auto mode
  prepares local fallback on startup. Verify the console entry in the installed wheel.
- Follow typed receivers through guards, collections, fields, annotated
  returns, context managers, bound methods, closures and direct callback
  invocations. Refresh cached Python facts and relink callers after edits.
- Keep confirmed violations alongside uncertain calls. Reject indirect
  fixture approvals and report forbidden call globs against resolved symbols.
- Separate retired code and lost call evidence from fixes in Git review.
  Block unverified removal of enforced call findings. Preserve member results
  when new files are outside the workspace. Enable the policy weakening gate
  in pull request CI.
- Report per-rule finding and file counts on large checks and reviews.

- Add `taut review` for Git and working-tree comparisons, policy impact,
  lost source coverage, new suppressions, function growth and role dependencies.
  Include a Markdown summary in pull request CI and grouped locations in JSON.
- Resolve session calls through `Annotated`, local aliases and re-exports.
  Recheck dependents after alias changes and preserve uncertain candidates.
- Track selected typed results and allow explicit empty effects on exact direct
  operations. Approved wrappers still require declared effects.
- Follow approved pytest clients into one direct helper when all observed
  callers supply an approved fixture. Keep mixed and ambiguous calls restricted.

- Speed up Python extraction by combining scope walks and tracking only names
  modified by each control-flow branch. Size process-pool work by pending source volume.
- Share pytest, FastAPI, Pydantic and database indexes within one revision.
  Resolve deep import cycles, re-exports and function summaries iteratively.
- Preserve warm analysis across unchanged checks and avoid repeated invalidation
  work for shared dependencies. Recheck endpoint options, constructors and
  private session helpers when edits in other modules can change their verdicts.
- Invalidate old daemon
  status and bind cached reports to source inventory, discovery issues and installed
  extensions. Verify edits and reversions with `scripts/benchmark_scaling.py`.

- Fix `TEST002` allowing HTTP calls through an unapproved fixture solely because one
  of its dependencies was approved. Require approval of the requested fixture itself;
  wrapper fixtures need explicit approval. Invalidate older rule decisions.

- Follow recursive local `pytest_plugins` registrations and `pytest_asyncio.fixture`;
  retain uncertainty for missing/dynamic plugins and imported fixture exports.
- Distinguish ordinary module marks, literal indirect/sequence parametrization, and
  unittest mock injection from fixture dependencies. Preserve local fixture precedence.

- Add opt-in `TEST003` fixture dependency policies per test role, including visible
  indirect and autouse fixtures. Report unresolved fixture requests as indeterminate.
- Resolve approved HTTP fixtures by module/class/conftest visibility instead of
  global fixture names; preserve literal fixture aliases and invalidate dependent checks.
- Document unit/integration/API role boundaries using existing `rule_zones`, import,
  call, and conftest placement policies. Add a standalone example and installed-wheel smoke.
- Marker/path consistency, full pytest collection, and runtime resource isolation
  remain outside the supported static test-layer checks.

## 0.10.1

- Separate receiver value types from callee identities. Model known HTTP responses, awaited
  async HTTP calls, process results and pipe handles; stop inventing factory/member chains.
  Clear inferred types on reassignment and conservatively join them across control flow.
- Distinguish reviewed no-effect catalog entries from missing classifications. Keep real
  HTTP/process/stream effects enforced and prevent project overrides of built-in effects.
  Preserve blocking I/O for Requests JSON decoding, which may consume a streamed body.
- Invalidate older Python analysis caches with adapter identity 13.

## 0.10.0

- Standardize all built-in diagnostics, remediation, CLI help, onboarding questions, and
  text/JSON messages in English. Preserve user-provided Unicode paths and identifiers.
  Invalidate older report/module caches and daemon status to avoid mixed-language output.
- Fix incremental atomicity analysis requeueing a removed caller from an old reverse graph.
- Retain the optional Rust summary/atomicity PoC and differential tests in the source repository.
  The published `pytaut` package uses Python by default and does not require or bundle Rust.
  Native expansion is on hold; the optional implementation is not a performance guarantee.

- Reduce retained memory by eliminating duplicate index-comparison tuples and empty module
  assurance evidence; share module-local symbol IDs and equal immutable function summaries.
  Release extractor callback cycles on success and failure without forcing global GC.
  Add a reproducible session-object census and explicitly warmed RSS measurements.

- Reuse validated module contributions and project indexes when their exact inputs are unchanged;
  publish new incremental identities only after successful assembly.
- Bound built-in FastAPI/SQLAlchemy propagation by unchanged exports, reuse audited async/time
  policy results under conservative semantic equality, and cache module assurance/exception evidence.
- Share immutable Python extraction values within a module, discard stale revision evidence,
  and add reproducible paired timing, semantic-edit parity, and retention acceptance runs.
  See the [performance guide](docs/performance.md) to measure a particular workload.

- Track known callback effects across multiple synchronous helper calls and module boundaries,
  preserving uncertainty on guarded paths and excluding storage, offloading, and reassignment.
  Validate transitive helper edits against fresh analysis.

- Model immediately invoked and locally assigned lambdas as callable facts while preserving
  deferred/offloaded lambda behavior. Specialize valid direct synchronous callback invocations;
  guarded/context-managed callback paths remain indeterminate.
- Split the resident check pipeline into analysis setup, policy execution, and reporting stages;
  move persistent module bundles into the cache layer.

- Clarify successful-check scope in text and additive JSON interpretation metadata; report
  effective rule levels and avoid a green success summary when assurance is incomplete.
- Recognize selected pathlib and Requests session blocking operations and exact constructor
  chains without treating project-owned lookalikes as library constructors.
- Track known catalog effects passed to invoked function parameters, including uncertainty where
  synchronous execution is not proven, default/keyword arguments, and helper propagation. Invalidate dependent effect checks
  when helper bodies change; bump Python adapter and affected rule behavior versions.
- Add a labeled detection evaluator that reports missed findings and uncertainty separately.
- Allow individual rules to be advisory during adoption while retaining strict assurance.
- Translate framework facts to neutral database operations outside PolicyContext, and share the
  repository dependency declaration between the independent convention checker and self-policy.

## 0.9.0

### Compact, inspectable configuration

- Add reusable role groups in allow lists and grouped effect symbols without changing expanded
  policy semantics or granting transitive permissions.
- Add read-only `taut config simplify` to remove redundant defaults and patterns, group identical
  effects, and verify semantic equivalence before printing a compact TOML proposal.
- Expand `taut config explain` with effective policy values, inherited configuration origins, and
  `--path` role, source-scope, priority, and allowed-import explanations.

### Stable conventions for growing projects

- Generate stable directory and filename role selectors during onboarding, with explicit priority
  support and no automatically generated per-file exclusions to hide role conflicts.
- Guide unclassified or semantically misplaced code toward declared role paths and code splitting.
- Verify add, rename, move, and delete workflows against unchanged configuration, including
  resident-versus-cold analysis and runtime, enum, import, and transaction enforcement.

## 0.8.0

### Faster incremental analysis

- Select serial or process-based AST analysis from the actual pending batch so one-file resident
  edits no longer create a process pool, while preserving deterministic large-batch ordering.
- Reuse direct function summaries and dependency components across revisions, with explicit SCC
  handling for recursive call graphs and bounded propagation when public summaries change.
- Replace TX003's per-edit project-wide fixed point with incremental write-range summaries and
  one-pass call ownership grouping.

### Indexed policy and flow operations

- Build canonical-symbol, class hierarchy, call, and external-call indexes once per policy
  revision instead of rescanning the project from individual rule evaluations.
- Reduce Python control-flow copying through copy-on-write scope snapshots and equal-state merge
  fast paths, and index import edges by importer for constant-time module lookup.

### Measured query foundation

- Add versioned semantic digests, explicit query dependency recording, and an opt-in shadow
  invalidation oracle without placing speculative graph construction on the normal check path.
- Add deterministic mixed-edit differential coverage, one-revision resident retention visibility,
  and automatic RSS plateau classification to the performance benchmark.
- Document reproducible real-project results and defer native acceleration until profiling shows
  that its compatibility and distribution cost is justified.

## 0.7.0

### Transitive safety analysis

- Added bounded first-party function summaries so transaction, external-call, async, and runtime
  rules follow project-owned helpers without spreading unrelated unresolved calls across modules.
- Made `TX002` recognize transitive `external.call` effects, including application wrappers whose
  HTTP implementation lives in another module.
- Distinguished session-resource lifetime from proven atomic transaction contexts and documented
  explicit `boundary_contexts` for SQLAlchemy and Tortoise projects.

### Stricter assurance with fewer configuration false positives

- Added semantic role audits for FastAPI routers, DTOs, Responses, exceptions, tests, and framework
  providers, plus liveness and kind checks for configured policy symbols.
- Made approved external-call wrappers optional: projects without one now complete audit and get
  actionable `LOG001` findings instead of being forced to configure a fictitious symbol.
- Limited snapshot version enforcement to root `SnapshotVn` contracts so nested component models
  inherit the root schema version without duplicate naming requirements.
- Added `.pyi` accounting, explicit `force_include` support for owned code under default ignored
  directories, and workspace detection for package members missing from the Taut manifest.

### Framework and contract precision

- Improved programmatic FastAPI route analysis, response mapping, Pydantic inheritance, exception
  hierarchy checks, SQLAlchemy/Tortoise persistence facts, and test fixture boundaries.
- Expanded role onboarding and source discovery while preserving reviewed project-specific policy
  instead of hard-coding layouts from any validation repository.

## 0.6.0

### Isolated workspace orchestration

- Added an explicit `[tool.taut.workspace]` manifest that runs each member with its own policy,
  import roots, cache, and analysis graph while aggregating root `check`, `audit`, and config output.
- Added generic init discovery for repositories containing multiple independent Python projects;
  combined root policies are refused and the workspace manifest is written only after member setup.
- Added explicit `[tool.taut] extend` inheritance with deterministic table overrides, array
  replacement, missing-file validation, and cycle rejection instead of implicit cascading.

### Proof-oriented onboarding

- Added init contract v6 with reviewed glob role selectors, exact exceptions, and blocking grouped
  questions for every low-confidence role instead of silently accepting `application`.
- Split safe observed import acceptance from individually reasoned risky-edge allow/deny decisions.
- Unified Python source inventory and exclusive test/migration/script path precedence across init
  and strict assurance, and preflight-audited generated policy before allowing a write.
- Replaced repeated text scans with one parsed source observation pass and semantic feature checks.
- Made repository-noise exclusions an engine-owned baseline and connected reasoned
  `[[tool.taut.exclusions]]` entries directly to source discovery, so generated configuration no
  longer repeats cache, VCS, build, virtual-environment, and dependency-directory patterns.

### Provider precision and extensibility

- Limited provider uncertainty to rule-relevant symbols and removed provider dependencies from
  rules that consume only core semantic facts, preventing unrelated module-wide exit-code-2 fanout.
- Preserved definite findings alongside target-local coverage gaps for public API field metadata.
- Allowed an approved external-call wrapper to be either the callable that owns the call or an
  enclosing context manager, covering centralized HTTP client methods without weakening LOG001.
- Added the public `OnboardingContributorV1` contract and
  `taut.onboarding_contributors.v1` entry point for third-party framework/provider discovery.

## 0.5.0

### Explicit cross-project contracts

- Separated class-level DTO, Request, Response, Enum, Exception, and Snapshot contracts from
  module architecture roles.
- Added one configurable Response mapper name while retaining strict typed-classmethod and
  explicit-field mapping requirements; bulk object/dict transfer remains rejected.
- Extended immutable DTO enforcement to Pydantic `ConfigDict(frozen=True)` models and configured
  first-party DTO bases.
- Made exception constructor/field code names configurable and scoped duplicate class names to
  their configured exception family while keeping public error-code uniqueness global.

### Framework and transaction precision

- Added `taut.pytest.fixtures@1` provenance and fixture-dependency facts so raw HTTP test-client
  exceptions require a proven approved fixture origin.
- Propagated Tortoise QuerySet identity through statically resolved first-party return values.
- Added `TX003` for multiple writes outside a proven transaction context or decorator, including
  capped interprocedural write summaries and relevant uncertainty propagation.
- Added static mapping-key summaries for endpoint documentation helpers without executing project
  code.

### Auditable onboarding and assurance

- Added schema/report/init v5, exact activation-symbol liveness and local kind checks, response
  mapper discovery, and transaction decorator configuration.
- Added a mandatory review of observed file-size recommendations or explicit project/role limits;
  init no longer hides the default size budget.
- Bumped the Python AST adapter identity and Tortoise provider version to prevent stale cache reuse
  across changed semantic facts.

## 0.4.0

### Tortoise ORM support

- Added the built-in `taut.tortoise` semantic provider for models, fields, relationships,
  connections, transactions, queries, and raw SQL.
- Connected Tortoise facts to database assurance, layer and query boundaries, transaction
  ownership, and raw-SQL enforcement without relying on receiver variable names.
- Added optional `transaction.provider_item_types` mappings for project-owned transaction
  wrappers while preserving SQLAlchemy wrapper compatibility.
- Added public plugin exports, onboarding detection/defaults, contract tests, and user guidance.

### Reviewable role onboarding

- Added exact singular/plural directory aliases for conventional backend roles without unsafe
  automatic word singularization.
- Added role observations with candidates, evidence, confidence, and explicit conflict state to
  the init JSON v4 contract.
- Added exact-path `roles` overrides and custom-directory `role_aliases` answers; conflicting
  evidence now blocks writes until an exact role decision is supplied.
- Added semantic corroboration for FastAPI routers, Pydantic schemas, and Tortoise models, while
  keeping low-confidence application fallback visible for review.
- Stopped treating comments containing `Snapshot` as snapshot-policy evidence.

### Package-aware source onboarding

- Added generic source-root evidence for uv workspaces, Hatch, setuptools, Poetry, PDM, and
  conventional `src` layouts to the init JSON v4 contract.
- Added explicit source-scope acceptance and `source_roots` overrides; missing or contradictory
  package metadata blocks automatic acceptance instead of being guessed.
- Included the packaging manifests used by discovery in the project digest so stale source-scope
  answers are rejected after workspace or build configuration changes.
- Made overlapping source roots deterministic: each Python file is analyzed once relative to its
  most specific root, while genuine duplicate module identities still fail discovery.

### Complete machine-readable onboarding decisions

- Versioned both proposals and answers at init schema v4 and reject missing or mismatched answer
  versions with regeneration guidance.
- Added validated answers for zones, reasoned exclusions, schema and exception symbols, enum
  modules, transaction providers, and external-call logging wrappers.
- Required activation details before writing policies for required schema, exception, enum,
  transaction, and external-call features instead of deferring predictable inactive-policy errors.
- Proposed only semantic providers supported by real import statements and centralized module ID,
  relative-import, and internal-import resolution across init and check.
- Expanded source-module conflict diagnostics with both paths and the source root used for each.

## 0.3.0

### Complete project assurance

- Added schema v4 feature expectations, reasoned source exclusions, exact not-applicable
  assertions, and approval/inline-ignore budgets.
- Strict checks now fail trust with exit code 2 when Python sources, architecture roles,
  selectors, or required backend policy surfaces are missing or inactive.
- Added structured assurance data to deterministic JSON report schema v4.

### AI-safe onboarding and extensions

- Added read-only `taut init` proposals with project digests, explicit machine-readable questions,
  stale-answer rejection, and atomic opt-in writes that never replace an existing configuration.
- Added `taut audit`, `taut config schema --format json`, and JSON rule discovery for automated
  setup and remediation loops.
- Strict third-party packs now require a versioned assurance auditor covering every registered
  rule; auditor identity participates in decision and cache compatibility.

### Verification and migration

- Added source-preserving v1-v3 to v4 migration and actionable assurance remediation output.
- Validated three application backends with no diagnostics, assurance issues, engine
  issues, skipped rules, or coverage gaps under reviewed temporary schema-v4 policies.
- Passed 1,141 tests at 90.15% branch coverage plus Ruff, mypy, Pyright, package builds, and an
  isolated installed-wheel smoke test.

## 0.2.1

### Policy precision and configuration

- Added reasoned, symbol-scoped approvals with zone scoping, used/unused approval audits, and
  deterministic inclusion in policy decision digests.
- Added per-rule zone configuration and role-specific file-size limits.
- Fixed session-rule unresolved-call fan-out so uncertainty remains local to relevant candidates
  instead of spreading across unrelated calls in a module.

### Runtime and extension hardening

- Hardened authenticated cache reports and daemon request handling, including safer runtime-state
  ownership and failure isolation.
- Stabilized Python semantic identity and conditional binding behavior for incremental providers.
- Expanded the public plugin API and documented third-party rule-pack integration.

### Verification and compatibility

- Added CI and release verification on Python 3.12, 3.13, and 3.14.
- Added isolated wheel installation and end-to-end smoke checks to the release test script.

## 0.2.0

### Semantic analysis and contracts

- Added versioned plugin/semantic contracts, capability-gated packs, deterministic provider
  ordering, and isolated provider failures.
- Added schema v3 configuration, explicit provider-list semantics, JSON report v3, provenance,
  deterministic decision digests, and 0.1.x/v1/v2 migration.
- Added resolver-aware uncertainty: relevant missing or ambiguous facts become `INDETERMINATE`.
- Supported runtime is Python 3.12+; see [`MIGRATION.md`](MIGRATION.md).

### Persistent incremental cache

- Added persistent report and module-analysis caches with bulk SQLite operations and deterministic
  cache keys that include project, configuration, adapter, resolver, source, and module identity.
- Added an authenticated project bundle for fast cross-process reuse. Payloads are HMAC-bound to
  their context and Python version, decoded through a closed domain-type allowlist, and treated as
  misses on any validation failure.
- Added incremental source hashing so unchanged projects reuse all modules and one-file edits
  reparse only the changed module while retaining exact no-cache output parity.

### Resident daemon

- Added a supervised, per-project incremental daemon with authenticated localhost requests,
  concurrent-client serialization, safe lifecycle management, automatic idle shutdown, and exact
  output parity with the canonical non-daemon pipeline.
- Added dependency-aware resident invalidation for unchanged, ordinary-file, and shared-base
  edits, with reusable module, provider, and policy-evaluation state.
- Added a reproducible benchmark that performs a real content change for every edit sample,
  selects targets by transitive import impact, checks canonical output parity, and records daemon
  RSS over repeated checks.
