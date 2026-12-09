"""Scout searches through a search API, not by reading Google, Bing or DuckDuckGo pages.

Those engines' terms forbid automated queries, and the old fallback sent rotating
browser user-agents to get past their bot detection. It is now opt-in
(scout.allow_html_search_fallback), and with no API key and the fallback off Scout
says there is nothing to search with instead of quietly returning nothing.
No test here makes a network request.
"""

from types import SimpleNamespace

import pytest

import sellbird.agents.scout as scout_mod
from sellbird.config import ScoutConfig


class FakeState:
    def __init__(self):
        self.actions = []

    async def log_action(self, action_type, agent, details=None):
        self.actions.append((action_type, agent, details))


def make_scout(monkeypatch, *, serper="", tinyfish="", allow_html=False):
    config = SimpleNamespace(
        icp=SimpleNamespace(titles=[], industries=[], geography=[]),
        scout=ScoutConfig(allow_html_search_fallback=allow_html))
    env = SimpleNamespace(serper_api_key=serper, tinyfish_api_key=tinyfish)
    scout = scout_mod.Scout(brain=None, state=FakeState(), config=config, env=env)
    scout.calls = []

    async def no_delay(*a, **k):
        return None

    monkeypatch.setattr(scout_mod.asyncio, "sleep", no_delay)

    async def fetch(url, **kw):
        scout.calls.append((url, kw))
        return None

    scout._fetch = fetch
    for name in ("serper", "tinyfish", "duckduckgo", "bing", "google"):
        setattr(scout, f"_search_{name}", _recorder(scout, name))
    return scout


def _recorder(scout, name):
    async def search(*args, **kw):
        scout.calls.append((name, args))
        return scout.answers.get(name, [])

    return search


@pytest.fixture(autouse=True)
def _answers():
    # each test sets scout.answers; default: every backend finds nothing
    yield


def with_answers(scout, **answers):
    scout.answers = answers
    return scout


@pytest.mark.asyncio
async def test_with_no_key_and_the_fallback_off_nothing_is_searched_and_it_says_so(monkeypatch, caplog):
    scout = with_answers(make_scout(monkeypatch), duckduckgo=[("https://x.example", "snippet")])
    assert await scout._web_search("roofers in denver") == []
    assert scout.calls == []                                   # no engine, no API, no request at all
    assert "TINYFISH_API_KEY" in caplog.text and "SERPER_API_KEY" in caplog.text
    assert [a[0] for a in scout.state.actions] == ["scout_no_search_provider"]


@pytest.mark.asyncio
async def test_the_missing_provider_is_reported_once_not_every_query(monkeypatch, caplog):
    scout = with_answers(make_scout(monkeypatch))
    for _ in range(3):
        assert await scout._web_search("q") == []
    assert len(scout.state.actions) == 1
    assert caplog.text.count("Scout can't search the web") == 1


@pytest.mark.asyncio
async def test_a_search_api_key_is_used_and_the_engines_stay_off_even_when_it_finds_nothing(monkeypatch):
    scout = with_answers(make_scout(monkeypatch, tinyfish="key-for-tests"), tinyfish=[])
    assert await scout._web_search("q") == []
    assert [c[0] for c in scout.calls] == ["tinyfish"]
    assert scout.state.actions == []                           # a provider exists: not the "none" case


@pytest.mark.asyncio
async def test_serper_then_tinyfish_in_order(monkeypatch):
    scout = with_answers(make_scout(monkeypatch, serper="s", tinyfish="t"), serper=[],
                         tinyfish=[("https://found.example", "x")])
    assert await scout._web_search("q") == [("https://found.example", "x")]
    assert [c[0] for c in scout.calls] == ["serper", "tinyfish"]


@pytest.mark.asyncio
async def test_opting_in_brings_the_old_engine_fallback_back_in_its_old_order(monkeypatch):
    scout = with_answers(make_scout(monkeypatch, allow_html=True), duckduckgo=[],
                         bing=[("https://b.example", "x")])
    assert await scout._web_search("q") == [("https://b.example", "x")]
    assert [c[0] for c in scout.calls] == ["duckduckgo", "bing"]
    assert scout.state.actions == []


@pytest.mark.asyncio
async def test_the_default_config_leaves_the_fallback_off(monkeypatch):
    # a config object with no scout section at all (older or hand-built) is also "off"
    config = SimpleNamespace(icp=SimpleNamespace(titles=[], industries=[], geography=[]))
    scout = scout_mod.Scout(brain=None, state=FakeState(), config=config, env=SimpleNamespace())

    async def no_delay(*a, **k):
        return None

    monkeypatch.setattr(scout_mod.asyncio, "sleep", no_delay)

    async def boom(*a, **k):
        raise AssertionError("an engine page was requested")

    for name in ("duckduckgo", "bing", "google"):
        setattr(scout, f"_search_{name}", boom)
    assert await scout._web_search("q") == []


@pytest.mark.asyncio
async def test_only_the_engine_pages_are_asked_for_as_a_browser_and_skip_robots(monkeypatch):
    """Decided by host inside _fetch: a search API is a service, an engine page is the opt-in
    fallback, anything else is a website that gets robots.txt and the honest identity."""
    import httpx
    sent = []

    def handler(request: httpx.Request):
        sent.append((request.url.host, request.url.path, request.headers["user-agent"]))
        return httpx.Response(404 if request.url.path == "/robots.txt" else 200, text="<html></html>")

    monkeypatch.setattr(scout_mod, "public_http_client",
                        lambda **kw: httpx.AsyncClient(transport=httpx.MockTransport(handler)))
    config = SimpleNamespace(icp=SimpleNamespace(titles=[], industries=[], geography=[]))
    scout = scout_mod.Scout(brain=None, state=FakeState(), config=config, env=SimpleNamespace())
    for url in ("https://html.duckduckgo.com/html/?q=x", "https://www.bing.com/search?q=x",
                "https://www.google.com/search?q=x"):
        await scout._fetch(url, retries=1)
    engine = list(sent)
    sent.clear()
    await scout._fetch("https://google.serper.dev/search", method="POST", json_body={"q": "x"}, retries=1)
    await scout._fetch("https://api.search.tinyfish.ai?query=x", retries=1)
    api = list(sent)
    sent.clear()
    await scout._fetch("https://some-roofer.example/team", retries=1)
    site = list(sent)

    assert len(engine) == 3 and all("Mozilla" in agent and path != "/robots.txt" for _h, path, agent in engine)
    assert len(api) == 2 and all(agent.startswith("Sellbird/") and path != "/robots.txt" for _h, path, agent in api)
    assert [path for _h, path, _a in site] == ["/robots.txt", "/team"]
    assert all(agent.startswith("Sellbird/") for _h, _p, agent in site)


def test_website_requests_carry_the_honest_identity_and_engine_requests_the_browser_one():
    config = SimpleNamespace(icp=SimpleNamespace(titles=[], industries=[], geography=[]))
    scout = scout_mod.Scout(brain=None, state=FakeState(), config=config, env=SimpleNamespace())
    assert scout._headers()["User-Agent"].startswith("Sellbird/")
    assert "Mozilla" in scout._headers(browser_ua=True)["User-Agent"]
