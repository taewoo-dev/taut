def test_storage(db):
    assert db["total"] == 6
