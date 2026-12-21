from app.client import ApiClient


def test_totals(api_client: ApiClient):
    assert api_client.get("/totals")["total"] == 6
