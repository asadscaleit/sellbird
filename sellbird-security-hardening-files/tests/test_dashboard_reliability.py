"""A failing database is an error, not an empty list; and People pages through everyone.

query_db() used to turn every exception (locked, corrupt, bad SQL) into [], so an
outage looked exactly like "no results". It now returns [] only when there is
nothing to read yet (no file, no table), and raises DatabaseError otherwise, which
the API answers as 500 database_unavailable. /api/prospects was capped at 200 with
no way to reach the rest. Every name here is made up.
"""

import asyncio
import contextlib
import sqlite3

import pytest

import sellbird.dashboard as dash
from sellbird.state import StateManager
from tests.test_dashboard_signals import client  # noqa: F401  (fixture)


def run(coro):
    return asyncio.run(coro)


def _sql(db, query, params=()):
    conn = sqlite3.connect(db)
    try:
        with conn:
            conn.execute(query, params)
    finally:
        conn.close()


def _init(client):  # noqa: F811
    run(StateManager(str(client.db_path)).init_db())


# ── query_db ──


def test_no_database_file_is_simply_no_data(client):  # noqa: F811
    assert not client.db_path.exists()
    assert run(dash.query_db("SELECT * FROM prospects")) == []
    assert client.get("/api/prospects").json() == []


def test_a_table_that_is_not_there_yet_is_no_data(client):  # noqa: F811
    sqlite3.connect(client.db_path).close()      # a database with no tables at all
    assert run(dash.query_db("SELECT * FROM prospects")) == []
    assert client.get("/api/prospects").json() == []


def test_a_column_the_database_does_not_have_yet_is_no_data(client):  # noqa: F811
    _init(client)
    assert run(dash.query_db("SELECT no_such_column FROM prospects")) == []


def test_a_corrupt_database_is_an_error_not_an_empty_list(client):  # noqa: F811
    client.db_path.write_bytes(b"this is not a sqlite database" * 50)
    with pytest.raises(dash.DatabaseError):
        run(dash.query_db("SELECT * FROM prospects"))
    r = client.get("/api/prospects")
    assert r.status_code == 500
    body = r.json()
    assert body["error"] == "database_unavailable"
    # No SQL, driver text or file path reaches the page.
    assert "sqlite" not in body["message"].lower() and str(client.db_path) not in r.text
    # The same security headers as every other answer.
    assert r.headers["cache-control"] == "no-store"


def test_a_locked_database_is_an_error(client, monkeypatch):  # noqa: F811
    _init(client)

    @contextlib.asynccontextmanager
    async def locked(_locator, **_kw):
        raise sqlite3.OperationalError("database is locked")
        yield

    monkeypatch.setattr(dash.storage, "connect", locked)
    with pytest.raises(dash.DatabaseError):
        run(dash.query_db("SELECT 1"))
    assert client.get("/api/prospects").status_code == 500


def test_bad_sql_is_an_error(client):  # noqa: F811
    _init(client)
    with pytest.raises(dash.DatabaseError):
        run(dash.query_db("SELEC * FORM prospects"))


def test_a_working_database_still_answers(client):  # noqa: F811
    _init(client)
    assert run(dash.query_db("SELECT 1 AS one")) == [{"one": 1}]


# ── People, a page at a time ──


def _people(client, n, overrides=None):  # noqa: F811
    overrides = overrides or {}
    _init(client)
    for i in range(n):
        cols = {"id": f"p{i:04d}", "first_name": f"First{i}", "last_name": "Person",
                "email": f"person{i}@example.com", "company": "Example Roofing", "title": "Owner",
                "created_at": f"2026-01-01 00:{i // 60:02d}:{i % 60:02d}"}
        cols.update(overrides.get(i, {}))
        _sql(client.db_path,
             f"INSERT INTO prospects ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))})",
             tuple(cols.values()))


def test_the_plain_request_is_unchanged_newest_200_as_a_bare_list(client):  # noqa: F811
    _people(client, 230)
    r = client.get("/api/prospects")
    rows = r.json()
    assert isinstance(rows, list) and len(rows) == 200
    assert rows[0]["id"] == "p0229"                      # newest first, as before
    assert r.headers["x-total-count"] == "230"
    assert all("opt_out_undone" in row for row in rows)


def test_offset_and_limit_reach_everyone_without_repeats_or_gaps(client):  # noqa: F811
    _people(client, 230)
    seen = []
    for offset in (0, 100, 200):
        page = client.get(f"/api/prospects?limit=100&offset={offset}").json()
        seen += [p["id"] for p in page]
    assert len(seen) == 230 and len(set(seen)) == 230
    assert seen == sorted(seen, reverse=True)


def test_rows_created_in_the_same_second_page_stably(client):  # noqa: F811
    _people(client, 40, {i: {"created_at": "2026-01-01 00:00:00"} for i in range(40)})
    seen = []
    for offset in range(0, 40, 10):
        seen += [p["id"] for p in client.get(f"/api/prospects?limit=10&offset={offset}").json()]
    assert len(set(seen)) == 40


def test_the_search_covers_everyone_not_only_the_first_page(client):  # noqa: F811
    _people(client, 230, {3: {"company": "Needle Plumbing"}})
    r = client.get("/api/prospects?q=needle")
    assert [p["id"] for p in r.json()] == ["p0003"]       # the 227th-newest, past a first page
    assert r.headers["x-total-count"] == "1"
    assert client.get("/api/prospects?q=NEEDLE").json()[0]["id"] == "p0003"   # any case
    assert client.get("/api/prospects?q=person3@example").json()[0]["id"] == "p0003"


def test_the_search_takes_percent_and_underscore_literally(client):  # noqa: F811
    _people(client, 5, {2: {"company": "50% Off_Roofing"}})
    assert [p["id"] for p in client.get("/api/prospects?q=50%25").json()] == ["p0002"]
    assert [p["id"] for p in client.get("/api/prospects?q=off_roof").json()] == ["p0002"]
    assert client.get("/api/prospects?q=%25%25").json() == []        # not a wildcard
    assert client.get("/api/prospects?q=a'%20OR%201=1--").json() == []   # not SQL


def test_a_stage_keeps_only_that_stage(client):  # noqa: F811
    _people(client, 6, {1: {"stage": "talking"}, 4: {"stage": "talking"}})
    r = client.get("/api/prospects?stage=talking")
    assert sorted(p["id"] for p in r.json()) == ["p0001", "p0004"]
    assert r.headers["x-total-count"] == "2"
    assert client.get("/api/prospects?stage=new").headers["x-total-count"] == "4"


@pytest.mark.parametrize("query", ["limit=0", "limit=501", "limit=-1", "offset=-1", "limit=abc"])
def test_out_of_range_paging_is_refused(client, query):  # noqa: F811
    _init(client)
    assert client.get(f"/api/prospects?{query}").status_code == 422


def test_the_agent_can_still_read_people_and_the_count_header_is_there(client, tmp_path):  # noqa: F811
    from fastapi.testclient import TestClient
    _people(client, 3)
    dash.agent_token_store.configure(tmp_path / "agent-token")
    token = dash.agent_token_store.get()
    try:
        with TestClient(dash.app, base_url="http://127.0.0.1:5555",
                        headers={"Authorization": f"Bearer {token}"}) as agent:
            r = agent.get("/api/prospects?limit=2")
            assert r.status_code == 200 and len(r.json()) == 2 and r.headers["x-total-count"] == "3"
    finally:
        dash.agent_token_store.configure(dash.AGENT_TOKEN_FILE)


def test_the_page_script_asks_for_pages_and_names_a_database_failure():
    """The browser side: no browser here, so check the contract in the source."""
    from pathlib import Path
    js = (Path(dash.__file__).parent / "web" / "app.js").read_text(encoding="utf-8")
    assert "X-Total-Count" in js and "loadProspects(true)" in js and "database_unavailable" in js
    assert "CONTACTS_SHOWN" not in js        # no fixed cap on what is drawn
