import pytest
from app.database import connect


@pytest.fixture
def db():
    return connect()
