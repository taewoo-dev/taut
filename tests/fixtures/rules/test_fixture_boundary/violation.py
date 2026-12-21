import pytest


@pytest.fixture
def database():
    return object()


def test_value(database):
    assert database is not None
