from detector.store import init_db

EXPECTED = {"domains", "matches", "results", "stage2", "labels", "junk", "runs", "stats", "dns"}

def test_schema_creates_all_tables():
    conn = init_db(":memory:")
    tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert EXPECTED <= tables
