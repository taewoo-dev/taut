from __future__ import annotations

import ast
from concurrent.futures import ProcessPoolExecutor
from contextlib import closing
from itertools import repeat

from taut.analysis.contracts import (
    ModuleAnalysisResult,
    ResolverSettings,
    SourceInput,
)
from taut.analysis.module_analysis import ModuleAnalysis
from taut.analysis.python.adapter import PythonFactExtractor
from taut.analysis.python.callback_sites import with_callback_sites
from taut.analysis.python.failed_analysis import failed_facts
from taut.analysis.python.identity import PYTHON_AST_IDENTITY
from taut.domain.facts import AnalysisStage
from taut.domain.issues import EngineIssue, EngineIssueKind
from taut.domain.location import SourceRange

_MINIMUM_PARALLEL_CHARS = 256 * 1024


def _worth_parallelizing(sources: tuple[SourceInput, ...], workers: int) -> bool:
    # Size only the pending work. One large file cannot be split across
    # workers, so limit its contribution to one worker's share.
    if workers <= 1:
        return False
    share = (_MINIMUM_PARALLEL_CHARS + workers - 1) // workers
    pending = 0
    for source in sources:
        pending += min(len(source.content), share)
        if pending >= _MINIMUM_PARALLEL_CHARS:
            return True
    return False


class PythonAstAdapter:
    identity = PYTHON_AST_IDENTITY

    def analyze_module(
        self,
        source: SourceInput,
        resolver: ResolverSettings | None = None,
    ) -> ModuleAnalysisResult:
        lifecycle = ModuleAnalysis()
        resolver_settings = resolver or ResolverSettings()
        try:
            tree = ast.parse(source.content, filename=source.path.value, type_comments=True)
            lifecycle.advance(AnalysisStage.PARSED)
            lifecycle.advance(AnalysisStage.INDEXED)
            lifecycle.advance(AnalysisStage.RESOLVED)
            with closing(PythonFactExtractor(source, resolver_settings)) as extractor:
                facts = extractor.extract(tree)
                relations = extractor.relations(facts)
                type_links = with_callback_sites(tree, facts, relations, extractor.type_links())
            lifecycle.advance(AnalysisStage.FACTS_READY)
            return ModuleAnalysisResult(
                facts=facts, issues=(), relations=relations, type_links=type_links
            )
        except SyntaxError as error:
            lifecycle.fail()
            line = max((error.lineno or 1) - 1, 0)
            column = max((error.offset or 1) - 1, 0)
            location = SourceRange(source.path, line, column, line, column)
            issue = EngineIssue(
                code="PY_PARSE_001",
                kind=EngineIssueKind.PARSE_FAILURE,
                message="Could not parse Python source.",
                location=location,
                cause=error.msg,
            )
            return ModuleAnalysisResult(facts=failed_facts(source), issues=(issue,))
        except Exception as error:  # analyzer failures must become explicit issues
            if lifecycle.stage is not AnalysisStage.FACTS_READY:
                lifecycle.fail()
            issue = EngineIssue(
                code="PY_ANALYSIS_001",
                kind=EngineIssueKind.ANALYSIS_FAILURE,
                message=f"Could not complete Python file analysis: {source.path.value}",
                location=SourceRange(source.path, 0, 0, 0, 0),
                cause=f"{error.__class__.__name__}: {error}",
            )
            return ModuleAnalysisResult(facts=failed_facts(source), issues=(issue,))

    def analyze_modules(
        self,
        sources: tuple[SourceInput, ...],
        resolver: ResolverSettings,
        workers: int,
    ) -> tuple[ModuleAnalysisResult, ...]:
        effective_workers = min(workers, len(sources))
        if not _worth_parallelizing(sources, effective_workers):
            return tuple(self.analyze_module(source, resolver) for source in sources)
        chunk_size = max(1, len(sources) // (effective_workers * 16))
        with ProcessPoolExecutor(max_workers=effective_workers) as executor:
            return tuple(
                executor.map(
                    _analyze_python_module,
                    sources,
                    repeat(resolver),
                    chunksize=chunk_size,
                )
            )


def _analyze_python_module(
    source: SourceInput,
    resolver: ResolverSettings,
) -> ModuleAnalysisResult:
    return PythonAstAdapter().analyze_module(source, resolver)
