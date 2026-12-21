import pytest
from app.client import ApiClient


@pytest.fixture
def api_client(db):
    return ApiClient()
