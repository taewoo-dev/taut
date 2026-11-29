# Does this route need a response model?

[The example](routes.py) has two FastAPI routes. One returns a JSON greeting. The other returns an HTML page and declares its return type as `Response`.

From the repository root, run:

```bash
uvx --python 3.12 --from pytaut==0.10.1 taut check examples/response-model --no-cache
```

```text
routes.py:7:2: error: [API001] Endpoint routes.greeting has no response_model declaration.
Check complete: 1 error, 0 warnings
```

Only the JSON route gets a diagnostic. Add `response_model=dict[str, str]` to its `@router.get(...)` decorator and rerun the command. The exit code changes from 1 to 0.

The HTML route uses `response_class=HTMLResponse` and a `-> Response` annotation. With Taut 0.10.1, changing that annotation to `-> HTMLResponse` produces another `API001`.

## What if the check never ran?

With the JSON route fixed, remove `"taut.fastapi"` from the `providers` list in [the policy](pyproject.toml), leaving the API feature required. Rerun the command with `--format json`.

| Run | Diagnostics | `assurance.complete` | Exit code |
| --- | --- | --- | --- |
| JSON route missing its response model | 1 | true | 1 |
| Response model added | 0 | true | 0 |
| FastAPI provider removed | 0 | false | 2 |

A CI job that checks the exit code catches both the missing declaration and the missing analysis.
