# Unit, integration and API policy example

From the repository root, using Taut 0.11.0 or later:

```sh
uv run taut check examples/test-layers --no-cache
```

The baseline passes. The database and API client are in-memory stand-ins;
Taut inspects their code and never starts a database or makes a network request.

To see a fixture violation, temporarily change `tests/unit/test_total.py` to:

```python
def test_total(db):
    assert db["total"] == 6
```

`TEST003` rejects the unit test's dependency on the DB fixture. The integration
and API tests are allowed to use that fixture by their respective policies.
Restoring the original test makes the example pass again.

Other checks in the example:

- Unit tests cannot import `app.database` or `app.client` (`ARCH001`, `BOUNDARY001`).
- Tests cannot depend on another test layer unless its role is explicitly allowed.
- API tests use the approved `api_client` fixture (`TEST002`).
- Only the root and API fixture directories may own `conftest.py` (`TEST001`).
- Fixture dependencies are followed indirectly, including the API client's `db` dependency.

See [test layer policies](../../docs/test-layers.md) for supported scope and limitations.
