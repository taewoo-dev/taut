from __future__ import annotations

import sys
from pathlib import Path

import msgspec
import pytest
from scripts.evaluate_detection import Case, Corpus, ProjectCorpus, evaluate, main, verify_baseline


def test_async_corpus_preserves_each_label_and_safe_control() -> None:
    path = Path(__file__).parents[1] / "fixtures/detection/async.json"
    corpus = msgspec.json.decode(path.read_bytes(), type=Corpus)
    violations = {
        "direct_sleep",
        "helper_sleep",
        "callback_sleep",
        "path_read",
        "session_get",
        "lambda_sleep",
    }
    controls = {"safe_compute", "store_callback", "offload", "shadowed_open"}
    assert violations <= {c.id for c in corpus.cases if c.violation and c.rule == "ASYNC001"}
    assert controls <= {c.id for c in corpus.cases if not c.violation and c.rule == "ASYNC001"}
    result = evaluate(corpus)
    rows = msgspec.convert(result["cases"], type=list[dict[str, object]])
    assert len(rows) == len(corpus.cases)
    for case, row in zip(corpus.cases, rows, strict=True):
        expected = "violation" if case.violation else "no_finding"
        assert row["observed"] == expected, case.id


def test_quality_metrics_do_not_count_uncertainty_as_detection() -> None:
    corpus = Corpus(
        1,
        "synthetic",
        "repository regression review",
        (
            Case(
                "direct",
                "ASYNC001",
                "import time\nasync def f():\n    time.sleep(1)",
                True,
                "synchronous sleep blocks the event loop",
            ),
            Case(
                "callback",
                "ASYNC001",
                "import time\ndef run(fn, enabled):\n    if enabled:\n        fn(1)\n"
                "async def f():\n    run(time.sleep, True)",
                True,
                "callback executes sleep synchronously",
            ),
            Case(
                "safe", "ASYNC001", "async def f():\n    return 1", False, "no blocking operation"
            ),
        ),
    )
    result = evaluate(corpus)
    assert result["metrics"] == {
        "true_positive": 1,
        "false_positive": 0,
        "false_negative": 1,
        "true_negative": 1,
        "indeterminate_positive": 1,
        "indeterminate_negative": 0,
        "precision": 1.0,
        "recall": 0.5,
        "positive_flag_rate": 1.0,
    }


@pytest.mark.parametrize(
    "corpus",
    [
        Corpus(2, "synthetic", "reviewer", ()),
        Corpus(1, "synthetic", "", ()),
        Corpus(
            1,
            "synthetic",
            "reviewer",
            (Case("unknown", "UNKNOWN001", "value = 1", False, "unknown rule"),),
        ),
        Corpus(
            1,
            "synthetic",
            "reviewer",
            (Case("broken", "ASYNC001", "def broken(:", False, "invalid source"),),
        ),
    ],
)
def test_invalid_corpus_cannot_produce_a_quality_score(corpus: Corpus) -> None:
    with pytest.raises(ValueError):
        evaluate(corpus)


def test_baseline_permits_new_cases_but_cannot_be_diluted() -> None:
    original = Case("v1", "ASYNC001", "async def f(): pass", False, "no effects")
    extra = msgspec.structs.replace(original, id="v2")
    before = Corpus(1, "synthetic", "reviewer", (original,))
    verify_baseline(before, msgspec.structs.replace(before, cases=(extra, original)))
    for changed in [
        (extra,),
        (msgspec.structs.replace(original, violation=True), extra),
        (msgspec.structs.replace(original, rule="TX001"), extra),
        (msgspec.structs.replace(original, source="pass"), extra),
    ]:
        with pytest.raises(ValueError, match="v1"):
            verify_baseline(before, msgspec.structs.replace(before, cases=changed))


@pytest.mark.parametrize(
    "source, violation",
    [
        ("async def f(): pass", True),
        ("import time\nasync def f(): time.sleep(1)", False),
        (
            "import time\ndef run(fn, enabled):\n    if enabled: fn(1)\n"
            "async def f(): run(time.sleep, True)",
            False,
        ),
    ],
)
def test_detection_gate_rejects_incorrect_or_unproven_labels(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, source: str, violation: bool
) -> None:
    case = Case("regression", "ASYNC001", source, violation, "test the exit contract")
    path = tmp_path / "cases.json"
    path.write_bytes(msgspec.json.encode(Corpus(1, "synthetic", "reviewer", (case,))))
    monkeypatch.setattr(
        sys, "argv", ["evaluate", str(path), "--require-clean", "--baseline", str(path)]
    )
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 1


@pytest.fixture
def project_corpus() -> ProjectCorpus:
    path = Path(__file__).parents[1] / "fixtures/detection/project.json"
    return msgspec.json.decode(path.read_bytes(), type=ProjectCorpus)


def _rows(result: dict[str, object]) -> list[dict[str, object]]:
    return msgspec.convert(result["cases"], type=list[dict[str, object]])


def _by_rule(result: dict[str, object]) -> dict[str, dict[str, object]]:
    return msgspec.convert(result["by_rule"], type=dict[str, dict[str, object]])


def test_project_labels_match_only_their_own_location_and_rule(
    project_corpus: ProjectCorpus,
) -> None:
    report = evaluate(project_corpus)
    assert report["strict"] is True and report["assurance_complete"] is True
    assert report["unlabeled_findings"] == {}
    assert set(_by_rule(report)) == {"TX001", "BOUNDARY001", "ASYNC001"}
    for metrics in _by_rule(report).values():
        assert metrics["count"] == 2 and metrics["uncertainty_rate"] == 0
        assert metrics["true_negative"] == 1 and metrics["true_positive"] == 1
        assert metrics["precision"] == metrics["recall"] == 1

    reversed_labels = tuple(
        msgspec.structs.replace(c, violation=not c.violation) for c in project_corpus.cases
    )
    reversed_result = evaluate(msgspec.structs.replace(project_corpus, cases=reversed_labels))
    for metrics in _by_rule(reversed_result).values():
        assert metrics["false_negative"] == metrics["false_positive"] == 1
        assert metrics["precision"] == metrics["recall"] == 0


def test_two_calls_on_one_line_are_distinct(project_corpus: ProjectCorpus) -> None:
    files = project_corpus.files.copy()
    files["app/router.py"] = files["app/router.py"].replace(
        "db.rollback()\n    await log.rollback()", "db.rollback(); await log.rollback()"
    )
    hit, safe = project_corpus.cases[:2]
    safe = msgspec.structs.replace(safe, line=4, column=32)
    report = evaluate(msgspec.structs.replace(project_corpus, files=files, cases=(hit, safe)))
    assert [r["observed"] for r in _rows(report)] == ["violation", "no_finding"]
    assert not any(r["uncertain"] for r in _rows(report))


@pytest.mark.parametrize(
    ("mutation", "gap"),
    [
        ("zone", "zone_inactive"),
        ("moved", "call_missing_or_ambiguous"),
        ("excluded", "source_out_of_scope"),
        ("untyped", "target_mismatch"),
        ("role", "role_mismatch"),
    ],
)
def test_coverage_loss_never_counts_as_a_clean_control(
    project_corpus: ProjectCorpus, mutation: str, gap: str
) -> None:
    files = project_corpus.files.copy()
    cfg = files["pyproject.toml"]
    if mutation == "zone":
        cfg += '\n[tool.taut.rule_zones]\nTX001 = ["test"]\n'
    elif mutation == "excluded":
        cfg = cfg.replace('include = ["app/*.py"]', 'include = ["app/storage.py"]')
    elif mutation == "role":
        cfg = cfg.replace("router", "worker").replace("app/worker.py", "app/router.py")
    elif mutation == "untyped":
        files["app/router.py"] = files["app/router.py"].replace("log: Journal", "log")
    else:
        files["app/router.py"] = "\n\n" + files["app/router.py"]
    files["pyproject.toml"] = cfg
    report = evaluate(msgspec.structs.replace(project_corpus, files=files))
    metrics = _by_rule(report)["TX001"]
    assert metrics["true_negative"] == 0 and metrics["indeterminate_negative"] == 1
    assert gap in str(_rows(report)[1]["gaps"])
    if mutation != "untyped":
        assert metrics["true_positive"] == metrics["positive_flag_rate"] == 0
        assert metrics["false_negative"] == metrics["indeterminate_positive"] == 1
        assert metrics["uncertainty_rate"] == 1 and metrics["precision"] is None


def test_absent_boundary_is_not_an_active_rule(project_corpus: ProjectCorpus) -> None:
    files = project_corpus.files.copy()
    files["pyproject.toml"] = files["pyproject.toml"].split("[[tool.taut.boundaries]]")[0]
    result = evaluate(msgspec.structs.replace(project_corpus, files=files))
    assert _by_rule(result)["BOUNDARY001"]["uncertainty_rate"] == 1.0
    assert _by_rule(result)["TX001"]["uncertainty_rate"] == 0.0
    assert "no_call_boundary" in str(_rows(result)[2]["gaps"])


def test_known_location_with_wrong_receiver_cannot_get_credit(
    project_corpus: ProjectCorpus,
) -> None:
    wrong = msgspec.structs.replace(project_corpus.cases[0], target="other.Session.rollback")
    cases = (wrong, *project_corpus.cases[1:])
    result = evaluate(msgspec.structs.replace(project_corpus, cases=cases))
    assert _rows(result)[0]["observed"] == "indeterminate"
    assert _rows(result)[0]["findings"] == 1
    assert _by_rule(result)["TX001"]["recall"] == 0


def test_unlabeled_calls_are_visible_without_diluting_precision(
    project_corpus: ProjectCorpus,
) -> None:
    files = project_corpus.files.copy()
    files["app/router.py"] += "    await db.rollback()\n"
    report = evaluate(msgspec.structs.replace(project_corpus, files=files))
    assert report["unlabeled_findings"] == {"TX001": 1}
    assert _by_rule(report)["TX001"]["true_positive"] == 1


def test_reject_duplicate_unpaired_and_unsafe_projects(project_corpus: ProjectCorpus) -> None:
    hit, safe = project_corpus.cases[:2]
    with pytest.raises(ValueError, match="duplicate rule"):
        evaluate(
            msgspec.structs.replace(
                project_corpus, cases=(hit, safe, msgspec.structs.replace(hit, id="copy"))
            )
        )
    with pytest.raises(ValueError, match="controls"):
        evaluate(msgspec.structs.replace(project_corpus, cases=(safe,)))
    for path in ("../escape.py", "/etc/escape.py", "C:/escape.py", "x\\escape.py", "data.txt"):
        files = {**project_corpus.files, path: "raise AssertionError()"}
        with pytest.raises(ValueError):
            evaluate(msgspec.structs.replace(project_corpus, files=files))


def test_project_baseline_preserves_sources_targets_and_labels(
    project_corpus: ProjectCorpus,
) -> None:
    first, *others = project_corpus.cases
    edited = msgspec.structs.replace(first, reason="More precise explanation")
    addition = msgspec.structs.replace(first, id="added", path="app/other.py")
    extended = msgspec.structs.replace(
        project_corpus,
        cases=(*project_corpus.cases, addition),
        files={**project_corpus.files, "app/other.py": project_corpus.files["app/router.py"]},
    )
    verify_baseline(project_corpus, extended)
    with pytest.raises(ValueError, match="baseline project changed"):
        verify_baseline(
            project_corpus,
            msgspec.structs.replace(
                extended,
                files={**extended.files, "app/storage.py": "pass"},
            ),
        )
    verify_baseline(
        project_corpus, msgspec.structs.replace(project_corpus, cases=(edited, *others))
    )
    for case in (
        msgspec.structs.replace(first, line=7),
        msgspec.structs.replace(first, target="other.rollback"),
        msgspec.structs.replace(first, role="other"),
    ):
        with pytest.raises(ValueError, match="baseline case changed"):
            verify_baseline(
                project_corpus, msgspec.structs.replace(project_corpus, cases=(case, *others))
            )
    with pytest.raises(ValueError, match="baseline project changed"):
        verify_baseline(project_corpus, msgspec.structs.replace(project_corpus, files={}))


def test_live_analysis_is_read_only_and_compares_frozen_outcomes(
    project_corpus: ProjectCorpus,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    project = tmp_path / "project"
    for path, source in project_corpus.files.items():
        dest = project / path
        dest.parent.mkdir(exist_ok=True, parents=True)
        dest.write_text(source)
    source_file = project / "app/storage.py"
    source_file.write_text(source_file.read_text() + "raise RuntimeError('must not execute')\n")
    corpus = msgspec.structs.replace(project_corpus, kind="reviewed_project", files={})
    manifest = tmp_path / "labels.json"
    manifest.write_bytes(msgspec.json.encode(corpus))
    args = ["evaluate", str(manifest), "--project", str(project)]
    monkeypatch.setattr(sys, "argv", args)
    main()
    baseline = tmp_path / "result.json"
    baseline.write_text(capsys.readouterr().out)
    assert not (project / ".taut_cache").exists()
    assert {p.relative_to(project).as_posix() for p in project.rglob("*") if p.is_file()} == set(
        project_corpus.files
    )
    # Change behavior in an imported helper without moving any label.
    source_file.write_text(source_file.read_text().replace("time.sleep(1)", "pass"))
    monkeypatch.setattr(sys, "argv", [*args, "--baseline-report", str(baseline)])
    with pytest.raises(SystemExit) as error:
        main()
    assert error.value.code == 1
    report = msgspec.json.decode(capsys.readouterr().out, type=dict[str, object])
    assert report["regressions"] == ["indirect-sleep"]


def test_external_policy_must_be_explicit_and_absolute(
    project_corpus: ProjectCorpus, tmp_path: Path
) -> None:
    project = tmp_path / "tree"
    policy = tmp_path / "taut.toml"
    for path, content in project_corpus.files.items():
        if path == "pyproject.toml":
            policy.write_text(content)
        else:
            (project / path).parent.mkdir(exist_ok=True, parents=True)
            (project / path).write_text(content)
    labels = msgspec.structs.replace(project_corpus, kind="reviewed_project", files={})
    result = evaluate(labels, project, policy)
    assert result["assurance_complete"] is True
    assert all(m["safe_control_pass_rate"] == 1 for m in _by_rule(result).values())
    with pytest.raises(ValueError, match="absolute"):
        evaluate(labels, project, Path("taut.toml"))
    with pytest.raises(ValueError, match="--project"):
        evaluate(project_corpus, config=policy)


def test_unrelated_module_gap_does_not_disqualify_exact_boundary_labels(
    project_corpus: ProjectCorpus,
) -> None:
    files = project_corpus.files.copy()
    files["app/router.py"] += (
        "\nasync def other(x: Session | Journal):\n    await x.execute('query')\n"
    )
    result = evaluate(msgspec.structs.replace(project_corpus, files=files))
    metrics = _by_rule(result)["BOUNDARY001"]
    assert metrics["true_negative"] == metrics["true_positive"] == 1
    assert metrics["uncertainty_rate"] == 0


@pytest.mark.parametrize(
    "name,rules",
    [
        ("receivers", {"TX001", "ASYNC001", "BOUNDARY001", "LOG001"}),
        ("flow", {"TX001", "ASYNC001", "BOUNDARY001", "SESSION001"}),
    ],
)
def test_project_checks_every_label_and_does_not_lose_negative_controls(
    name: str, rules: set[str]
) -> None:
    path = Path(__file__).parents[1] / f"fixtures/detection/{name}.json"
    corpus = msgspec.json.decode(path.read_bytes(), type=ProjectCorpus)
    report = evaluate(corpus)
    assert report["strict"] is True and report["assurance_complete"] is True
    assert report["unlabeled_findings"] == {}
    assert set(_by_rule(report)) == rules
    for metrics in _by_rule(report).values():
        assert metrics["uncertainty_rate"] == 0
        assert metrics["precision"] == metrics["recall"] == 1
        assert metrics["safe_control_pass_rate"] == 1


def test_opaque_context_factories_lose_credit_for_both_commit_calls() -> None:
    path = Path(__file__).parents[1] / "fixtures/detection/flow.json"
    corpus = msgspec.json.decode(path.read_bytes(), type=ProjectCorpus)
    files = corpus.files.copy()
    files["app/router.py"] = files["app/router.py"].replace("resources: Resources", "resources")
    report = evaluate(msgspec.structs.replace(corpus, files=files))
    uncertain = [row for row in _rows(report) if row["uncertain"]]
    assert {row["id"] for row in uncertain} == {"factory-commit", "audit-commit"}
    for row in uncertain:
        assert row["observed"] == "indeterminate"
        assert row["gaps"] == ["target_unresolved"]
    metrics = _by_rule(report)["TX001"]
    assert metrics["indeterminate_positive"] == metrics["indeterminate_negative"] == 1
    assert metrics["recall"] == metrics["safe_control_pass_rate"] == 0.5
