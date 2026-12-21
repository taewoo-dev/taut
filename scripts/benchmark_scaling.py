"""Time resident checks, including a real policy violation and its removal.

Use the same script and fixture checkout with different PYTHONPATHs to compare
two engines. Only staged files in a temporary directory are edited.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import shutil
import statistics
import tempfile
import time
from pathlib import Path

from taut.check_service import CheckRequest, CheckResult, ResidentCheckSession, run_check_request

_ROOT = Path(__file__).resolve().parents[1]
_API_CONFIG = """[tool.taut]
schema_version = 5
packs = ["taut.backend"]
providers = ["taut.python-core", "taut.fastapi", "taut.pydantic"]
strict = true
include = ["app/*.py"]
source_roots = ["."]
[tool.taut.roles]
router = ["app/router*.py"]
schema = ["app/schema*.py"]
[tool.taut.allow]
router = ["schema"]
schema = []
[tool.taut.code_conventions]
router_roles = ["router"]
schema_roles = ["schema"]
response_config_symbols = ["app.schema0.DEFAULT_CONFIG"]
[tool.taut.rules]
SCHEMA001 = "advisory"
API002 = "advisory"
API003 = "advisory"
[tool.taut.assurance.features]
api = "required"
schema = "required"
dto = "absent"
snapshot = "absent"
exception_registry = "absent"
enum = "absent"
database = "absent"
transaction = "absent"
external_calls = "absent"
security = "absent"
tests = "absent"
migrations = "absent"
scripts = "absent"
"""


def _stage(root: Path, checkout: Path, workload: str, size: int) -> tuple[Path, str, str]:
    if workload == "self":
        # Copy Python files outside src too. Strict assurance audits the inventory.
        shutil.copyfile(checkout / "pyproject.toml", root / "pyproject.toml")
        for folder in ("src", "scripts", "tests", "typings", "examples", "docs/launch"):
            for path in (checkout / folder).rglob("*"):
                if path.suffix in {".py", ".pyi"} and path.is_file() and not path.is_symlink():
                    target = root / path.relative_to(checkout)
                    target.parent.mkdir(exist_ok=True, parents=True)
                    shutil.copyfile(path, target)
        return root / "src/taut/domain/ids.py", "from taut.policy.rule import Rule", "ARCH001"
    if workload == "pytest":
        shutil.copytree(
            checkout / "examples/test-layers",
            root,
            dirs_exist_ok=True,
            ignore=shutil.ignore_patterns(".taut_cache", "__pycache__"),
        )
        for i in range(size):
            (root / f"tests/unit/test_load_{i:04}.py").write_text(
                "import pytest\n@pytest.fixture\ndef local_data(): return 1\n"
                + "".join(f"def test_{j}(local_data): assert local_data\n" for j in range(8))
            )
        return root / "tests/unit/test_load_0000.py", "def test_new(db): assert db", "TEST003"
    app = root / "app"
    app.mkdir()
    (root / "pyproject.toml").write_text(_API_CONFIG)
    for i in range(size):
        (app / f"router{i}.py").write_text(f"""from fastapi import APIRouter
from app.schema{i} import Payload
router = APIRouter()
OPTIONS = {{"responses": {{}}, "response_model": Payload}}
@router.get('/{i}', **OPTIONS)
def endpoint_{i}() -> Payload:
    "Fetch one payload."
    return Payload(id={i}, name='item')
""")
        (app / f"schema{i}.py").write_text("""from pydantic import BaseModel, Field, ConfigDict
DEFAULT_CONFIG = ConfigDict(frozen=True)
class Payload(BaseModel):
    model_config = ConfigDict(frozen=True)
    id: int = Field(description="ID")
    name: str = Field(description="Name")
""")
    return app / "router0.py", "import app.router1", "ARCH001"


def _output(result: CheckResult) -> tuple[bytes, bytes, int]:
    if result.report is None or result.issues or result.exit_code == 2:
        raise RuntimeError(f"incomplete check: {result.stdout[-900:]!r} {result.stderr[:500]!r}")
    return result.stdout, result.stderr, result.exit_code


def _result_digest(output: bytes) -> str:
    # Changing a rule's invalidation strategy updates the decision digest even
    # when the report itself is identical. Keep the raw hash as well.
    payload = json.loads(output)
    del payload["decision_digest"]
    return hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()


def benchmark(checkout: Path, workload: str, size: int, repeats: int) -> dict[str, object]:
    if repeats < 1 or size < 2 or workload not in {"self", "api", "pytest"}:
        raise ValueError("expected a valid workload, size >= 2 and repeats >= 1")
    modules = 0
    samples: dict[str, list[float]] = {
        key: [] for key in ("initial", "unchanged", "edit", "revert")
    }
    with tempfile.TemporaryDirectory(prefix="taut-scaling-") as directory:
        root = Path(directory).resolve()
        path, edit, rule = _stage(root, checkout, workload, size)
        original = path.read_bytes()
        modified = original + b"\n" + edit.encode() + b"\n"
        request = CheckRequest(root, output_format="json")
        # Independent full checks serve as oracles outside the timed regions.
        clean = _output(run_check_request(request))
        path.write_bytes(modified)
        edited = run_check_request(request)
        changed = _output(edited)
        detected = edited.report is not None and any(
            item.rule_id.value == rule for item in edited.report.diagnostics
        )
        if clean[2] != 0 or changed[2] != 1 or not detected:
            raise RuntimeError(f"expected successful baseline followed by {rule} violation")
        for _ in range(repeats):
            path.write_bytes(original)
            with ResidentCheckSession(root) as session:
                for phase, values in samples.items():
                    if phase == "edit":
                        path.write_bytes(modified)
                    elif phase == "revert":
                        path.write_bytes(original)
                    start = time.perf_counter()
                    result = session.check(request)
                    values.append((time.perf_counter() - start) * 1000)
                    if _output(result) != (changed if phase == "edit" else clean):
                        raise RuntimeError(f"{phase} differs from a fresh check")
                    if phase == "initial":
                        modules = result.counters.reparsed_modules
    return {
        "workload": workload,
        "modules": modules,
        "python": platform.python_version(),
        "platform": platform.platform(),
        "median_ms": {phase: statistics.median(values) for phase, values in samples.items()},
        "samples_ms": samples,
        "result_sha256": [_result_digest(output[0]) for output in (clean, changed)],
        "json_sha256": [hashlib.sha256(output[0]).hexdigest() for output in (clean, changed)],
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("workload", choices=("self", "api", "pytest"))
    parser.add_argument("--checkout", type=Path, default=_ROOT, help="Taut fixture checkout")
    parser.add_argument("--size", type=int, default=500, help="test files or router/schema pairs")
    parser.add_argument("--repeats", type=int, default=5)
    args = parser.parse_args()
    print(json.dumps(benchmark(args.checkout, args.workload, args.size, args.repeats), indent=2))


if __name__ == "__main__":
    main()
