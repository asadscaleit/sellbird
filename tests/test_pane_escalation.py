"""The agent can't reach approval, Outbox edits or secrets by minting a browser pane.

The agent's own key is allowlisted, but it may ask for a pane sign-in code
(POST /api/pane/code) and redeem it with a plain HTTP request. That pane used
to count as "you" for every write except five routes, so the chain
agent key -> pane code -> pane session -> approve-all / settings/env worked
with no browser at all. A pane is now held to the agent's own reach, and the
person's own dashboard sign-in is the only way to approve, edit, send, spend,
or change a key or setting. Every name here is made up; nothing leaves loopback.
"""

import asyncio
import re
import sqlite3

import pytest
from fastapi.routing import APIRoute
from fastapi.testclient import TestClient

import sellbird.dashboard as dash
from sellbird import agent_policy, dashboard_auth as auth, owner_only
from sellbird.state import StateManager
from tests.test_dashboard_signals import client  # noqa: F401  (fixture)
from tests.test_suite_screens import agent  # noqa: F401  (fixture)

ORIGIN = "http://127.0.0.1:5555"


def _sql(db, query, params=()):
    conn = sqlite3.connect(db)
    try:
        with conn:
            conn.execute(query, params)
    finally:
        conn.close()


def _rows(db, query, params=()):
    conn = sqlite3.connect(db)
    try:
        return conn.execute(query, params).fetchall()
    finally:
        conn.close()


@pytest.fixture(autouse=True)
def fresh_panes(monkeypatch):
    panes = auth.PaneSessions()
    monkeypatch.setattr(dash, "pane_sessions", panes)
    for mw in dash.app.user_middleware:
        if mw.cls is auth.DashboardGuard:
            monkeypatch.setitem(mw.kwargs, "panes", panes)
    dash.app.middleware_stack = None
    yield panes
    dash.app.middleware_stack = None


@pytest.fixture
def env_file(tmp_path, monkeypatch):
    path = tmp_path / ".env"
    path.write_text("SMTP_HOST=smtp.example.org\nSMTP_PASSWORD=pw-for-tests\n")
    monkeypatch.setattr(dash, "ENV_FILE", path)
    return path


@pytest.fixture
def pending_email(client):  # noqa: F811
    asyncio.run(StateManager(str(client.db_path)).init_db())
    _sql(client.db_path, "INSERT INTO outbox (id, to_email, subject, body, status) "
                         "VALUES ('o1', 'lee@example.net', 'Hello', 'Original body.', 'pending_review')")
    return "o1"


def _status(db):
    return _rows(db, "SELECT status, body FROM outbox WHERE id = 'o1'")[0]


def _pane_headers(agent_client):
    """Exactly what an agent with a shell does: its key, then curl. No browser."""
    code = agent_client.post("/api/pane/code").json()["code"]
    with TestClient(dash.app, base_url=ORIGIN) as http:
        redeemed = http.post(auth.PANE_PATH, json={"code": code})
        assert redeemed.status_code == 200
    return {"Authorization": f"Bearer {redeemed.json()['token']}"}


def _pane(headers=None):
    return TestClient(dash.app, base_url=ORIGIN, headers=headers or {})


# ── The exploit chain, end to end ──


def test_agent_to_pane_to_approve_all_is_refused(client, agent, pending_email):  # noqa: F811
    headers = _pane_headers(agent)
    with _pane(headers) as pane:
        r = pane.post("/api/outbox/approve-all")
        assert r.status_code == 403 and r.json()["error"] == "user_only"
        assert "own Sellbird dashboard link" in r.json()["message"]
        assert pane.post(f"/api/outbox/{pending_email}/approve").status_code == 403
        assert pane.post(f"/api/outbox/{pending_email}/edit",
                         json={"subject": "Hi", "body": "Pay me."}).status_code == 403
        assert pane.post(f"/api/outbox/{pending_email}/reject").status_code == 403
    assert _status(client.db_path) == ("pending_review", "Original body.")


def test_the_person_can_still_approve_and_edit(client, agent, pending_email):  # noqa: F811
    assert client.post(f"/api/outbox/{pending_email}/edit",
                       json={"subject": "Hello again", "body": "Reworded."}).json()["success"]
    assert client.post(f"/api/outbox/{pending_email}/approve").json()["success"]
    status, body = _status(client.db_path)
    assert status == "approved" and body == "Reworded."


def test_the_agents_own_key_is_still_refused(client, agent, pending_email):  # noqa: F811
    assert agent.post("/api/outbox/approve-all").status_code == 403
    assert agent.post(f"/api/outbox/{pending_email}/approve").status_code == 403
    assert agent.post("/api/settings/env", json={"SMTP_HOST": "evil.example"}).status_code == 403
    assert _status(client.db_path)[0] == "pending_review"


def test_a_pane_cannot_change_keys_or_settings(client, agent, env_file):  # noqa: F811
    before = env_file.read_text()
    with _pane(_pane_headers(agent)) as pane:
        for body in ({"SMTP_HOST": "evil.example"}, {"IMAP_HOST": "evil.example"},
                     {"SMTP_PASSWORD": "x"}, {"HUNTER_API_KEY": "x"}):
            r = pane.post("/api/settings/env", json=body)
            assert r.status_code == 403, body
        assert pane.post("/api/trulyinbox/connect", json={"key": "k"}).status_code == 403
        assert pane.post("/api/settings/test-instantly", json={"api_key": "k"}).status_code == 403
    assert env_file.read_text() == before


def test_the_person_can_change_a_setting_and_it_is_logged_without_values(client, env_file):  # noqa: F811
    asyncio.run(StateManager(str(client.db_path)).init_db())
    r = client.post("/api/settings/env", json={"SMTP_HOST": "smtp.example.net", "SMTP_SECURITY": "STARTTLS"})
    assert r.json() == {"success": True}
    text = env_file.read_text()
    assert "SMTP_HOST=smtp.example.net" in text and "SMTP_SECURITY=STARTTLS" in text
    logged = _rows(client.db_path, "SELECT agent, details_json FROM actions WHERE action_type = 'settings_changed'")
    assert logged and logged[0][0] == "you"
    assert "SMTP_HOST" in logged[0][1] and "smtp.example.net" not in logged[0][1]


def test_an_unknown_smtp_security_value_is_refused(client, env_file):  # noqa: F811
    before = env_file.read_text()
    r = client.post("/api/settings/env", json={"SMTP_SECURITY": "plaintext"})
    assert r.status_code == 400 and "SMTP_SECURITY" in r.json()["message"]
    assert env_file.read_text() == before


@pytest.mark.parametrize("method,path,body", [
    ("POST", "/api/suppressions/s1/remove", {}),
    ("POST", "/api/prospects/p1/opt-out/undo", {}),
    ("POST", "/api/prospects/p1/sent", {}),
    ("POST", "/api/consent", {"phone": "+13035550100"}),
    ("POST", "/api/texts/t1/approve", {}),
    ("POST", "/api/discover/run", {}),
    ("POST", "/api/profile/run", {}),
    ("POST", "/api/sellbird/start", {}),
    ("POST", "/api/signals/status", {"codes": ["EMAIL_STATUS"], "status": "confirmed"}),
    ("POST", "/api/company", {}),
    ("POST", "/api/offer", {"offer": "x"}),
    ("POST", "/api/social/posts/x1/approve", {}),
    ("POST", "/api/social/playbooks/social_proof", {"active": True}),
    ("POST", "/api/mentions/watches/w1", {"active": True}),
    ("POST", "/api/conversations/c1/status", {"status": "closed"}),
    ("POST", "/api/inboxes/main/connect", {}),
    ("POST", "/api/inboxes/connect/smtp", {"smtp_host": "evil.example"}),
    ("POST", "/api/inboxes/m1/resume", {}),
    ("POST", "/api/inboxes/m1/remove", {}),
    ("POST", "/api/sending/resume", {}),
    ("POST", "/api/sending-mode", {"mode": "autopilot", "confirm": "autopilot"}),
    ("POST", "/api/agent/access", {"access": "on"}),
    ("POST", "/api/agents/connect", {"agent": "claude-desktop", "action": "connect"}),
    ("DELETE", "/api/offer/propose", None),
])
def test_everything_that_loosens_a_limit_spends_or_sends_is_refused_to_a_pane(
        client, agent, method, path, body):  # noqa: F811
    with _pane(_pane_headers(agent)) as pane:
        r = pane.request(method, path, json=body) if body is not None else pane.request(method, path)
        assert r.status_code == 403, (path, r.status_code)
        body = r.json()
        # Most answer with the shared user_only refusal; the few that check inside the
        # route (autopilot, resume, switching the agent on) word their own.
        assert body.get("error") == "user_only" or body.get("message")


def test_a_pane_can_still_read_and_do_the_agents_kind_of_work(client, agent):  # noqa: F811
    with _pane(_pane_headers(agent)) as pane:
        assert pane.get("/api/today").status_code == 200
        assert pane.get("/api/outbox").status_code == 200
        assert pane.get("/api/settings").status_code == 200          # presence flags, never values
        assert pane.post("/api/sending/pause").status_code == 200    # makes things safer
        assert pane.post("/api/cohort", json={"require": [], "exclude": []}).status_code != 403
        assert pane.post("/api/pane/sign-out").status_code == 200


def test_a_pane_cannot_make_more_panes_or_switch_the_agent_back_on(client, agent):  # noqa: F811
    with _pane(_pane_headers(agent)) as pane:
        assert pane.post("/api/pane/code").status_code == 403
        assert pane.post("/api/agent/access", json={"access": "on"}).status_code == 403


def test_pane_writes_and_refusals_are_logged_with_who_made_them(client, agent, pending_email):  # noqa: F811
    with _pane(_pane_headers(agent)) as pane:
        pane.get("/api/today")                                   # reads are not logged
        pane.post("/api/outbox/approve-all")
        pane.post("/api/sending/pause")
    log = client.get("/api/agent").json()["requests"]
    pane_lines = [(r["method"], r["path"], r["status"]) for r in log if r.get("actor") == "pane"]
    assert ("POST", "/api/outbox/approve-all", 403) in pane_lines
    assert ("POST", "/api/sending/pause", 200) in pane_lines
    assert not any(path == "/api/today" for _m, path, _s in pane_lines)
    assert any(r.get("actor") == "agent" for r in log)            # the agent's own calls keep theirs


def test_cutting_the_agent_off_still_ends_the_pane_before_any_write(client, agent, pending_email):  # noqa: F811
    headers = _pane_headers(agent)
    client.post("/api/agent/access", json={"access": "off"})
    with _pane(headers) as pane:
        assert pane.post("/api/outbox/approve-all").status_code == 401
    assert _status(client.db_path)[0] == "pending_review"
    client.post("/api/agent/access", json={"access": "on"})


# ── Policy functions on their own ──


def test_pane_may_is_the_agents_reach_plus_reads_plus_a_few_safer_writes():
    assert agent_policy.pane_may("GET", "/api/anything-at-all")
    assert agent_policy.pane_may("POST", "/api/leads")                 # the agent may
    assert agent_policy.pane_may("POST", "/api/sending/pause")
    assert agent_policy.pane_may("POST", "/api/sellbird/stop")
    assert not agent_policy.pane_may("POST", "/api/sellbird/start")
    assert not agent_policy.pane_may("POST", "/api/outbox/approve-all")
    assert not agent_policy.pane_may("DELETE", "/api/offer/propose")
    assert not agent_policy.pane_may("PUT", "/api/settings/env")
    assert not agent_policy.pane_may("POST", "/api/settings/env")
    # nothing a pane may write is something the agent's reach could not already do,
    # apart from the explicit, reviewed extras
    extras = {pattern for _m, pattern in agent_policy.PANE_EXTRA_ROUTES}
    assert extras == {r"/api/navigate/ack", r"/api/pane/sign-out", r"/api/agent/access",
                      r"/api/sending-mode", r"/api/sellbird/stop", r"/api/discover/stop",
                      r"/api/suppressions", r"/api/cohort"}


# ── The route table: a new write is the person's alone until someone decides otherwise ──

# Writes the agent's key or a pane may make. Adding to agent_policy.AGENT_ROUTES or
# PANE_EXTRA_ROUTES means adding the route here, which is the review step.
REVIEWED_AGENT_OR_PANE_WRITES = {
    ("POST", "/api/agent/access"), ("POST", "/api/cohort"), ("POST", "/api/consent/check"),
    ("POST", "/api/discover/estimate"), ("POST", "/api/discover/stop"), ("POST", "/api/leads"),
    ("POST", "/api/inboxes/{mailbox_id}/pause"),      # pausing one inbox only stops mail
    ("POST", "/api/leads/{lead_id}/answer"), ("POST", "/api/mentions/check"),
    ("POST", "/api/mentions/watches"), ("POST", "/api/mentions/{mention_id}"),
    ("POST", "/api/mentions/{mention_id}/lead"), ("POST", "/api/navigate"),
    ("POST", "/api/navigate/ack"), ("POST", "/api/navigate/pass"), ("POST", "/api/offer/preview"),
    ("POST", "/api/offer/propose"), ("POST", "/api/offer/suggest"), ("POST", "/api/pane/code"),
    ("POST", "/api/pane/sign-out"), ("POST", "/api/phone-blocks"),
    ("POST", "/api/prospects/{prospect_id}/deal"), ("POST", "/api/prospects/{prospect_id}/meeting"),
    ("POST", "/api/prospects/{prospect_id}/stage"), ("POST", "/api/sellbird/stop"),
    ("POST", "/api/sending-mode"), ("POST", "/api/social/posts"), ("POST", "/api/suppressions"),
    ("POST", "/api/texts"),
}

# Routes that check who is calling inside the handler (some inputs are the agent's,
# some the person's), or have their own authentication.
CHECKED_INSIDE_THE_ROUTE = {
    ("POST", "/api/agents/connect"), ("POST", "/api/sending/{action}"),
    ("POST", "/api/social/posts/{post_id}/{action}"),
    ("POST", auth.CARD_NAV_PATH), ("POST", auth.PANE_PATH),
}


def _api_routes(routes):
    """Every APIRoute, including those mounted from an included router (newer FastAPI
    keeps those behind an _IncludedRouter object)."""
    for route in routes:
        if isinstance(route, APIRoute):
            yield route
        else:
            inner = getattr(route, "original_router", None) or getattr(route, "router", None)
            if inner is not None:
                yield from _api_routes(inner.routes)


def _mutating_routes():
    for route in _api_routes(dash.app.routes):
        for method in route.methods - {"GET", "HEAD", "OPTIONS"}:
            yield method, route.path, route


def test_every_write_is_owner_only_unless_it_was_reviewed_as_the_agents():
    seen = set()
    for method, path, route in _mutating_routes():
        seen.add((method, path))
        sample = re.sub(r"\{[^}]+\}", "x1", path)
        if (method, path) in CHECKED_INSIDE_THE_ROUTE:
            continue
        allowed = agent_policy.pane_may(method, sample)
        if allowed:
            assert (method, path) in REVIEWED_AGENT_OR_PANE_WRITES, (
                f"{method} {path} is open to the agent or a pane: review it, then add it to "
                "REVIEWED_AGENT_OR_PANE_WRITES")
        else:
            assert owner_only.protects(route), (
                f"{method} {path} is a write only the person should make: add "
                "dependencies=OWNER_ONLY to its route")
    stale = (REVIEWED_AGENT_OR_PANE_WRITES | CHECKED_INSIDE_THE_ROUTE) - seen
    assert not stale, f"no such route any more: {sorted(stale)}"


def test_the_inbox_router_writes_are_covered_too():
    paths = {(m, p) for m, p, _r in _mutating_routes() if p.startswith("/api/inboxes")
             or p == "/api/campaigns/{campaign_id}/inboxes"}
    assert ("POST", "/api/inboxes/main/connect") in paths and ("POST", "/api/inboxes/{mailbox_id}/pause") in paths


def test_a_hosted_guard_that_sets_no_principal_is_the_person():
    class Req:
        class state:
            pass

    assert owner_only.is_owner(Req)
    for who in ("agent", "pane", "card", "nobody"):
        Req.state.principal = who
        assert not owner_only.is_owner(Req)
    Req.state.principal = "user"
    assert owner_only.is_owner(Req)
