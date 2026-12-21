from __future__ import annotations

from collections.abc import Iterable
from typing import Any

import pytest
from tests.utils.builders import make_source

from taut.analysis.contracts import ModuleAnalysisResult, ResolverSettings, SourceInput
from taut.analysis.python.language_adapter import PythonAstAdapter


@pytest.mark.parametrize("count,largest", [(2, 0), (120, 0), (120, 300_000)])
def test_small_pending_batch_stays_in_process(
    monkeypatch: pytest.MonkeyPatch,
    count: int,
    largest: int,
) -> None:
    class UnexpectedExecutor:
        def __init__(self, **_: object) -> None:
            raise AssertionError("small batches must not create a process pool")

    monkeypatch.setattr(
        "taut.analysis.python.language_adapter.ProcessPoolExecutor", UnexpectedExecutor
    )
    sources = tuple(
        make_source(f"app/m{i}.py", f"value = {i} #" + ("x" * largest if i == 0 else ""))
        for i in range(count)
    )

    results = PythonAstAdapter().analyze_modules(sources, ResolverSettings(), workers=4)

    assert tuple(result.facts.module.id for result in results) == tuple(
        source.module_id for source in sources
    )


def test_parallel_batch_caps_workers_and_preserves_order(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    observed: dict[str, int] = {}

    class InlineExecutor:
        def __init__(self, *, max_workers: int) -> None:
            observed["workers"] = max_workers

        def __enter__(self) -> InlineExecutor:
            return self

        def __exit__(self, *_: object) -> None:
            return None

        def map(
            self,
            function: Any,
            sources: Iterable[SourceInput],
            resolvers: Iterable[ResolverSettings],
            *,
            chunksize: int,
        ) -> Iterable[ModuleAnalysisResult]:
            observed["chunksize"] = chunksize
            return map(function, sources, resolvers)

    monkeypatch.setattr("taut.analysis.python.language_adapter.ProcessPoolExecutor", InlineExecutor)
    sources = tuple(
        make_source(f"app/module_{index:03}.py", f"value = {index} #" + "x" * 3000)
        for index in range(100)
    )

    results = PythonAstAdapter().analyze_modules(sources, ResolverSettings(), workers=200)

    assert observed == {"workers": 100, "chunksize": 1}
    assert tuple(result.facts.module.id for result in results) == tuple(
        source.module_id for source in sources
    )


def test_few_large_modules_use_real_workers_and_match_serial_results() -> None:
    sources = tuple(
        make_source(
            f"app/m{index}.py",
            f"def f{index}(items):\n    return [v for v in items if v]\n#" + "x" * 70_000,
        )
        for index in range(4)
    )

    class RequireWorkerAdapter(PythonAstAdapter):
        def analyze_module(
            self,
            source: SourceInput,
            resolver: ResolverSettings | None = None,
        ) -> ModuleAnalysisResult:
            raise AssertionError("large batches should run in child processes")

    resolver = ResolverSettings()
    results = RequireWorkerAdapter().analyze_modules(sources, resolver, workers=2)
    assert results == PythonAstAdapter().analyze_modules(sources, resolver, workers=1)
