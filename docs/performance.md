# Performance contract

`scripts/benchmark_performance.py` has three explicit modes:

* Synthetic scaling (`--scale small|medium|large`) generates deterministic
  generic Python or mixed FastAPI + SQLAlchemy + Pydantic projects at 8, 32,
  and 96 modules. These results are labeled `mode: synthetic`; they are not
  measurements of a real checkout.
* Real checkout (`--real-checkout PATH --requested N`) reads Python files from
  the named checkout only. It reports `requested`, `discovered`, `complete`,
  `partial`, `failed`, `status`, wall time, normalized RSS bytes, throughput,
  snapshot digest, analysis issues, and actual `PolicyRunResult.engine_issues`.
  It never writes files or starts a watcher; `files_read` makes the read scope
  auditable, and the command has no watcher implementation.
* Resident daemon (`--daemon-benchmark PATH`) stages discovered sources and the
  active configuration into a temporary project. It compares every daemon result
  byte-for-byte with `--daemon never`, applies a distinct fixed-width comment edit
  before every ordinary/shared sample, records invalidation counters, exercises
  restart and concurrent clients, and samples the daemon process RSS.

Synthetic benchmark repeats are independent runs. There is no warm-cache claim:
each repeat constructs a fresh adapter/analyzer and executes analysis, all
built-in providers, and the real `PolicyEngine`. Every repeat must preserve the
same snapshot digest, module count, and zero analysis/engine issues.

RSS uses `resource.getrusage().ru_maxrss`, normalized to bytes (`bytes` on
macOS, `KiB * 1024` on Linux). Measurements expose `rss_bytes`, not a
platform-dependent `rss_kib` value.

```sh
uv run python scripts/benchmark_performance.py --scale all --repeats 3
uv run python scripts/benchmark_performance.py --generic --scale medium
uv run python scripts/benchmark_performance.py \
  --real-checkout /path/to/checkout --requested 952 --scale small
uv run python scripts/benchmark_performance.py --scale small --repeats 1 \
  --daemon-benchmark /path/to/checkout \
  --daemon-timing-repeats 5 --daemon-memory-checks 30
```

Set `--requested` to the expected source count of your checkout. A complete result
has matching requested, discovered, and complete counts, with zero partial/failed
sources and `status=complete`. Do not present synthetic runs as real-project evidence.

## Cache and daemon correctness

Both acceleration modes must preserve stdout, stderr, and exit-code parity with
canonical analysis. See [operations](operations.md) for commands and lifecycle.

The fast bundle is an optimization, not a source of truth. Missing keys, invalid
signatures, incompatible interpreters, malformed payloads, disallowed types, and
I/O failures become cache misses and fall back to canonical analysis.

The daemon benchmark selects ordinary and shared sources by transitive inbound
impact. Interpret edit timings alongside reparsed modules, reused evaluations,
source count, machine details, and memory samples. Measure your own workload;
no universal latency or memory bound is promised.

## Baseline enforcement

The JSON schema is `pytaut-performance-baseline-v1`. Save one benchmark JSON
artifact, then compare a later run with:

```sh
uv run python scripts/benchmark_performance.py \
  --scale all --repeats 3 --baseline baseline.json
```

Comparison uses the median of repeats and returns exit code 1 if wall time is
over 2x the baseline (with a 0.05-second floor) or RSS is over 3x (with a
1-MiB floor). The comparison payload lists each scale/metric violation, making
the contract enforceable in CI rather than advisory prose.

Existing checked-in representative fixtures remain under
`tests/fixtures/providers/fastapi` and `tests/fixtures/providers/sqlalchemy`;
the generated mixed fixture supplements them without touching external repos.
`scripts/test.sh` remains the full static/test/build verification entrypoint.

## Repeated checks on larger projects

The installed `taut` command and `python -m taut.cli` use the same console
entry point. A single explicit `--daemon required` or `--daemon=required` on
`check` keeps the local analyzer out of the client process. A daemon failure
then stops the check. Daemon management, top-level help and version queries
also use this lightweight path.

For interactive use, `taut check . --daemon auto` loads the analyzer at startup
so a failed daemon request can fall back to local execution. The default
`--daemon never`, repeated or abbreviated daemon flags and the in-process
`taut.cli.main(argv)` API also load the full application.

To compare two revisions, use the same Python environment, script and fixture
checkout for both. Include the test-layer example and its policy in the fixture
checkout. Run these commands from the checkout containing this benchmark with
`BASE` set to the other checkout and the project's virtual environment active.

```sh
for workload in self api pytest; do
  PYTHONPATH="$BASE/src" python scripts/benchmark_scaling.py "$workload" --checkout . > "before-$workload.json"
  PYTHONPATH="$PWD/src" python scripts/benchmark_scaling.py "$workload" --checkout . > "after-$workload.json"
done
```

The benchmark creates a temporary project and uses an in-process
`ResidentCheckSession`. Each of five repetitions starts a new session, performs an
initial check, repeats it unchanged, introduces a violation and then reverts it.
Timing includes source discovery, analysis, policy evaluation, assurance and JSON
rendering. It excludes fixture writes, interpreter startup, daemon transport and
the two independent full checks used for comparison. The OS file cache may be warm.

- `self` copies Taut's own Python sources and project configuration. The edit makes
  a shared domain module import the policy layer.
- `api` generates 500 FastAPI router and Pydantic schema pairs. A new router-to-router
  import violates `ARCH001`. The fixture also produces advisory diagnostics.
- `pytest` adds 500 unit test files with eight tests each to the test-layer example.
  Each file has its own fixture with the same name. An added test requests a
  disallowed database fixture and triggers `TEST003`.

Use `--size` to vary the number of generated files or pairs and `--repeats` to
collect more samples. Each timed result must match the fresh stdout, stderr and
exit code byte-for-byte. Compare `json_sha256` for exact JSON parity across engines.
When a deliberate rule contract change alters `decision_digest`, `result_sha256`
also compares the parsed JSON with only that field removed. Review any differences
before interpreting latency. These workloads measure supported static checks and
do not predict latency on a different codebase or hardware.

### Local comparison

These are medians in milliseconds from five sessions per engine on one arm64
Mac running CPython 3.14.0. Both engines analyzed identical inputs. The baseline
was the working tree before these optimizations, including the pending pytest
fixture rules. The self-check used a frozen copy of that tree.

| Workload | Initial | Unchanged | Violation added | Reverted |
|---|---:|---:|---:|---:|
| Taut, 192 modules | 1,754 → 1,428 | 50 → 32 | 600 → 356 | 564 → 418 |
| Generated API, 1,000 modules | 2,223 → 826 | 120 → 76 | 266 → 166 | 246 → 166 |
| Generated tests, 508 modules | 4,585 → 438 | 59 → 27 | 4,302 → 115 | 4,170 → 103 |

The fresh reports for these three workloads matched across revisions except for
`decision_digest`, which includes rule invalidation settings. Separate regression
tests cover edits where earlier incremental checks missed a violation.

An earlier measurement on the small architecture demo recorded a median of
176 → 70 ms across nine paired CLI launches against running daemons. A disk
report cache hit took 173 → 176 ms. Those figures include subprocess startup
and predate the current console entry point. Measure the installed version
with the intended daemon mode before using them as a latency estimate.
Report lookup checks the project inventory and extension environment before
accepting a cache hit.
