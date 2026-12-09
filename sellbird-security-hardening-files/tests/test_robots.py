"""robots.txt compliance (RFC 9309) in the profiler, Scout and the trainer's crawler.

The parser and policy are tested on their own, then each crawler against a fake
network (httpx.MockTransport or a dict of pages). Nothing here reaches a real site.
"""

import httpx
import pytest

import sellbird.agents.scout as scout_mod
import sellbird.collectors.profile as profile_mod
import sellbird.trainer as trainer_mod
from sellbird.config import CrawlConfig, ScoutConfig, SellbirdConfig, load_config
from sellbird.robots import Fetched, RobotsPolicy, default_user_agent, parse


# ── The parser ──


def allowed(robots, url, token="sellbird"):
    return parse(robots).allowed(url, token)


def test_no_rules_allow_everything():
    assert allowed("", "https://a.example/anything")
    assert allowed("User-agent: *\nDisallow:\n", "https://a.example/anything")   # empty Disallow


def test_disallow_all_and_allow_exceptions_longest_match_wins():
    robots = "User-agent: *\nDisallow: /\nAllow: /about\n"
    assert not allowed(robots, "https://a.example/")
    assert not allowed(robots, "https://a.example/team")
    assert allowed(robots, "https://a.example/about")
    assert allowed(robots, "https://a.example/about-us/")           # prefix of the Allow rule


def test_a_tie_goes_to_allow():
    robots = "User-agent: *\nDisallow: /page\nAllow: /page\n"
    assert allowed(robots, "https://a.example/page")


def test_the_group_naming_sellbird_beats_the_wildcard_group():
    robots = ("User-agent: *\nDisallow: /\n\n"
              "User-agent: Sellbird\nDisallow: /private/\n")
    assert allowed(robots, "https://a.example/team")
    assert not allowed(robots, "https://a.example/private/x")
    assert not allowed(robots, "https://a.example/team", token="otherbot")   # falls to *


def test_several_user_agent_lines_share_one_group():
    robots = "User-agent: FooBot\nUser-agent: Sellbird\nDisallow: /nope\n"
    assert not allowed(robots, "https://a.example/nope")
    assert allowed(robots, "https://a.example/ok")


def test_user_agent_matching_ignores_case():
    robots = "USER-AGENT: SELLBIRD\nDISALLOW: /x\n"
    assert not allowed(robots, "https://a.example/x")


@pytest.mark.parametrize("rule,path,expected", [
    ("/*.pdf$", "/files/menu.pdf", False),
    ("/*.pdf$", "/files/menu.pdf?download=1", True),       # $ anchors the end
    ("/*.pdf$", "/files/menu.pdfx", True),
    ("/private*/", "/private-area/", False),
    ("/*?sessionid=", "/home?sessionid=1", False),
    ("/a/*/c", "/a/b/c", False),
    ("/a/*/c", "/a/b/d", True),
])
def test_wildcards_and_end_anchor(rule, path, expected):
    assert allowed(f"User-agent: *\nDisallow: {rule}\n", f"https://a.example{path}") is expected


def test_the_query_string_is_part_of_what_is_matched():
    robots = "User-agent: *\nDisallow: /search?q=\n"
    assert not allowed(robots, "https://a.example/search?q=roofers")
    assert allowed(robots, "https://a.example/search")


def test_percent_encoding_is_compared_after_decoding():
    robots = "User-agent: *\nDisallow: /caf%C3%A9\n"
    assert not allowed(robots, "https://a.example/caf%C3%A9/menu")
    assert not allowed(robots, "https://a.example/café/menu")


def test_comments_bom_blank_lines_and_junk_are_ignored():
    robots = ("﻿# a comment\nUser-agent: *   # trailing\n\nDisallow: /x # why\n"
              "this line is nonsense\nSitemap: https://a.example/sitemap.xml\n")
    assert not allowed(robots, "https://a.example/x")
    assert allowed(robots, "https://a.example/y")


def test_rules_before_any_user_agent_apply_to_nobody():
    assert allowed("Disallow: /\n", "https://a.example/")


def test_robots_txt_itself_is_always_fetchable():
    assert allowed("User-agent: *\nDisallow: /\n", "https://a.example/robots.txt")


def test_crawl_delay_is_read_per_group_and_bad_values_are_ignored():
    rules = parse("User-agent: *\nCrawl-delay: 2\n\nUser-agent: Sellbird\nCrawl-delay: 7.5\n")
    assert rules.crawl_delay("sellbird") == 7.5 and rules.crawl_delay("other") == 2.0
    assert parse("User-agent: *\nCrawl-delay: soon\n").crawl_delay() == 0.0
    assert parse("User-agent: *\nCrawl-delay: -4\n").crawl_delay() == 0.0


def test_a_hostile_pattern_cannot_stall_the_crawl():
    """Many wildcards used to make a regex backtrack for minutes: a site could hang the crawler."""
    import time
    rules = parse("User-agent: *\nDisallow: /" + "*a" * 60 + "b\n")
    started = time.monotonic()
    assert rules.allowed("https://a.example/" + "a" * 5000 + "c")           # no match: allowed
    assert not rules.allowed("https://a.example/" + "a" * 200 + "b")        # a match: disallowed
    huge = parse("User-agent: *\nDisallow: /" + "x" * 50_000 + "\n")      # an absurdly long rule
    huge.allowed("https://a.example/" + "x" * 50_000)
    assert time.monotonic() - started < 2.0


@pytest.mark.parametrize("pattern,path,expected", [
    ("/a*b*c", "/aXXbYYc", False), ("/a*b*c", "/aXXbYY", True), ("/a*b*c$", "/aXXbYYc", False),
    ("/a*b*c$", "/aXXbYYcZ", True), ("/*/x$", "/y/x", False), ("/*/x$", "/y/x/z", True),
    ("/a*a$", "/a", True),                      # the star can't reuse the first a as its last
    ("/a*a$", "/aa", False), ("/*", "/anything", False), ("/", "/x", False),
    ("/exact$", "/exact", False), ("/exact$", "/exactly", True), ("*", "/x", False),
])
def test_the_linear_matcher_agrees_with_what_the_rules_mean(pattern, path, expected):
    assert allowed(f"User-agent: *\nDisallow: {pattern}\n", f"https://a.example{path}") is expected


def test_a_huge_file_is_cut_not_crashed_on():
    body = "User-agent: *\nDisallow: /x\n" + ("# padding\n" * 200_000)
    assert not allowed(body, "https://a.example/x")


# ── The policy: statuses, caching, delay ──


class FakeSite:
    def __init__(self, answers):
        self.answers = answers           # origin -> Fetched or Exception
        self.asked = []

    async def __call__(self, url):
        self.asked.append(url)
        answer = self.answers.get(url.rsplit("/robots.txt", 1)[0], Fetched(404))
        if isinstance(answer, Exception):
            raise answer
        return answer


def policy(answers, **kw):
    fetch = FakeSite(answers)
    return RobotsPolicy(fetch, **kw), fetch


@pytest.mark.asyncio
async def test_a_missing_robots_txt_allows_everything():
    p, fetch = policy({"https://a.example": Fetched(404)})
    assert await p.permit("https://a.example/team")


@pytest.mark.asyncio
@pytest.mark.parametrize("status", [401, 403, 410])
async def test_other_client_errors_also_mean_no_limits_stated(status):
    p, _ = policy({"https://a.example": Fetched(status)})
    assert await p.permit("https://a.example/team")


@pytest.mark.asyncio
@pytest.mark.parametrize("answer", [Fetched(500), Fetched(503), Fetched(429), Fetched(None),
                                    OSError("connection reset")])
async def test_an_unreachable_robots_txt_means_hands_off(answer):
    p, _ = policy({"https://a.example": answer})
    assert not await p.permit("https://a.example/team")
    assert p.summary() == {"a.example": 1}


@pytest.mark.asyncio
async def test_unreachable_is_retried_later_and_found_is_kept_a_day():
    now = [0.0]
    answers = {"https://a.example": Fetched(503)}
    p, fetch = policy(answers, clock=lambda: now[0])
    assert not await p.permit("https://a.example/")
    assert not await p.permit("https://a.example/team")
    assert len(fetch.asked) == 1                       # cached, not asked again
    answers["https://a.example"] = Fetched(200, "User-agent: *\nDisallow:\n")
    now[0] += 31 * 60
    assert await p.permit("https://a.example/team")    # the site recovered
    now[0] += 23 * 3600
    assert await p.permit("https://a.example/team")
    assert len(fetch.asked) == 2                       # still inside 24 hours
    now[0] += 2 * 3600
    await p.permit("https://a.example/team")
    assert len(fetch.asked) == 3                       # a day later: asked again


@pytest.mark.asyncio
async def test_each_site_has_its_own_rules_and_http_is_not_https():
    p, fetch = policy({"https://a.example": Fetched(200, "User-agent: *\nDisallow: /\n"),
                       "https://b.example": Fetched(404)})
    assert not await p.permit("https://a.example/")
    assert await p.permit("https://b.example/")
    assert await p.permit("http://a.example/")         # another origin: its own file
    assert {u for u in fetch.asked} == {"https://a.example/robots.txt", "https://b.example/robots.txt",
                                        "http://a.example/robots.txt"}


@pytest.mark.asyncio
async def test_robots_txt_is_never_gated_by_itself_and_non_pages_pass():
    p, fetch = policy({"https://a.example": Fetched(200, "User-agent: *\nDisallow: /\n")})
    assert await p.permit("https://a.example/robots.txt")
    assert await p.permit("ftp://a.example/x") and await p.permit("not a url")
    assert fetch.asked == []


@pytest.mark.asyncio
async def test_switched_off_asks_nothing_and_allows_everything():
    p, fetch = policy({"https://a.example": Fetched(200, "User-agent: *\nDisallow: /\n")}, enabled=False)
    assert await p.permit("https://a.example/team")
    assert fetch.asked == [] and p.summary() == {}


@pytest.mark.asyncio
async def test_a_crawl_delay_is_waited_out_between_requests_and_capped():
    now, slept = [100.0], []

    async def sleep(seconds):
        slept.append(seconds)
        now[0] += seconds

    p, _ = policy({"https://a.example": Fetched(200, "User-agent: *\nCrawl-delay: 3\n"),
                   "https://slow.example": Fetched(200, "User-agent: *\nCrawl-delay: 500\n")},
                  clock=lambda: now[0], sleep=sleep, max_crawl_delay=10)
    await p.permit("https://a.example/1")
    assert slept == []                                  # the first request waits for nothing
    now[0] += 1
    await p.permit("https://a.example/2")
    assert slept == [pytest.approx(2.0)]                # 3 s apart, 1 s already passed
    await p.permit("https://slow.example/1")
    now[0] += 1
    await p.permit("https://slow.example/2")
    assert slept[-1] == pytest.approx(9.0)              # capped at 10 s, not 500


@pytest.mark.asyncio
async def test_blocked_pages_are_counted_and_logged_once(caplog):
    caplog.set_level("INFO", logger="sellbird.robots")
    p, _ = policy({"https://a.example": Fetched(200, "User-agent: *\nDisallow: /team\n")})
    for _ in range(3):
        assert not await p.permit("https://a.example/team")
    assert p.summary() == {"a.example": 3}
    assert sum("leaving a.example alone" in r.message for r in caplog.records) == 1


def test_the_default_identity_is_honest():
    agent = default_user_agent()
    assert agent.startswith("Sellbird/") and "open-source sales agent" in agent
    assert "Mozilla" not in agent and "Chrome" not in agent


# ── Config ──


def test_defaults_respect_robots_and_leave_html_search_off():
    config = load_config("sellbird.yaml")
    assert config.crawl.respect_robots is True and config.crawl.user_agent == ""
    assert config.scout.allow_html_search_fallback is False
    assert CrawlConfig().max_crawl_delay == 10 and ScoutConfig().allow_html_search_fallback is False


def test_an_old_config_without_the_new_sections_still_loads(tmp_path):
    text = (tmp_path / "x.yaml")
    base = open("sellbird.yaml", encoding="utf-8").read()
    start, stop = base.index("crawl:"), base.index("# Optional: check each new recipient")
    text.write_text(base[:start] + base[stop:], encoding="utf-8")
    config = load_config(str(text))
    assert isinstance(config, SellbirdConfig) and config.crawl.respect_robots is True


def test_the_user_agent_override_is_one_clean_line():
    assert CrawlConfig(user_agent="MyBot/1\r\nX-Evil: 1").user_agent == "MyBot/1X-Evil: 1"


# ── The profiler, on a fake network ──


def site_client(handler):
    """What public_http_client() builds, over a mock transport."""
    def build(**kwargs):
        return httpx.AsyncClient(transport=httpx.MockTransport(handler), headers=kwargs.get("headers"),
                                 follow_redirects=True)
    return build


class Network:
    def __init__(self, pages, robots=None, robots_status=200):
        self.pages, self.robots, self.robots_status = pages, robots, robots_status
        self.requests = []

    def handler(self, request: httpx.Request):
        self.requests.append((str(request.url), request.headers.get("user-agent", "")))
        if request.url.path == "/robots.txt":
            if self.robots is None and self.robots_status == 200:
                return httpx.Response(404)
            return httpx.Response(self.robots_status, text=self.robots or "")
        html = self.pages.get(str(request.url))
        return httpx.Response(200, text=html, headers={"content-type": "text/html"}) if html else httpx.Response(404)

    def fetched_pages(self):
        return [u for u, _ in self.requests if not u.endswith("/robots.txt")]


PAGE = "<html><title>Example Roofing</title><body>" + ("hello " * 200) + "</body></html>"


@pytest.mark.asyncio
async def test_the_profiler_leaves_a_disallowed_page_alone_and_says_so(monkeypatch, caplog):
    caplog.set_level("INFO")
    net = Network({"https://example.test": PAGE, "https://example.test/about": PAGE},
                  robots="User-agent: *\nDisallow: /about\n")
    monkeypatch.setattr(profile_mod, "public_http_client", site_client(net.handler))
    async with profile_mod.ProfileCollector(None, set()) as c:
        assert await c._get("https://example.test") == PAGE
        assert await c._get("https://example.test/about") == ""
    assert "https://example.test/about" not in net.fetched_pages()
    assert c.robots_blocked == {"example.test"}


@pytest.mark.asyncio
async def test_a_site_that_disallows_everything_is_reported_as_left_alone_not_unreachable(
        monkeypatch, caplog):
    caplog.set_level("INFO")
    net = Network({"https://example.test": PAGE}, robots="User-agent: *\nDisallow: /\n")
    monkeypatch.setattr(profile_mod, "public_http_client", site_client(net.handler))

    class State:
        async def mark_company_profiled(self, _id):
            pass

    async with profile_mod.ProfileCollector(State(), {"TECH_STACK"}) as c:
        obs = await c.profile_company({"id": "c1", "name": "Example", "domain": "example.test"},
                                      "example.test")
    assert obs == [] and net.fetched_pages() == []
    assert any("robots.txt disallows it for Sellbird" in r.message for r in caplog.records)
    assert not any(r.message == "profile: example.test unreachable" for r in caplog.records)


@pytest.mark.asyncio
async def test_a_robots_server_error_means_no_page_is_requested(monkeypatch):
    net = Network({"https://example.test": PAGE}, robots_status=503)
    monkeypatch.setattr(profile_mod, "public_http_client", site_client(net.handler))
    async with profile_mod.ProfileCollector(None, set()) as c:
        assert await c._get("https://example.test") == ""
    assert net.fetched_pages() == []


@pytest.mark.asyncio
async def test_no_robots_txt_reads_the_site_as_before(monkeypatch):
    net = Network({"https://example.test": PAGE})
    monkeypatch.setattr(profile_mod, "public_http_client", site_client(net.handler))
    async with profile_mod.ProfileCollector(None, set()) as c:
        assert await c._get("https://example.test") == PAGE


@pytest.mark.asyncio
async def test_switching_respect_off_reads_everything_and_never_asks(monkeypatch):
    net = Network({"https://example.test/about": PAGE}, robots="User-agent: *\nDisallow: /\n")
    monkeypatch.setattr(profile_mod, "public_http_client", site_client(net.handler))
    async with profile_mod.ProfileCollector(None, set(), crawl=CrawlConfig(respect_robots=False)) as c:
        assert await c._get("https://example.test/about") == PAGE
    assert not any(u.endswith("/robots.txt") for u, _ in net.requests)


@pytest.mark.asyncio
async def test_the_profiler_identifies_itself_honestly_or_as_configured(monkeypatch):
    net = Network({"https://example.test": PAGE})
    monkeypatch.setattr(profile_mod, "public_http_client", site_client(net.handler))
    async with profile_mod.ProfileCollector(None, set()) as c:
        await c._get("https://example.test")
    assert {agent for _u, agent in net.requests} == {default_user_agent()}
    net.requests.clear()
    async with profile_mod.ProfileCollector(None, set(), crawl=CrawlConfig(user_agent="AcmeBot/2")) as c:
        await c._get("https://example.test")
    assert {agent for _u, agent in net.requests} == {"AcmeBot/2"}


@pytest.mark.asyncio
async def test_the_ai_crawler_signal_still_reads_robots_txt(monkeypatch):
    robots = "User-agent: GPTBot\nDisallow: /\n"
    net = Network({"https://example.test": PAGE}, robots=robots)
    monkeypatch.setattr(profile_mod, "public_http_client", site_client(net.handler))
    async with profile_mod.ProfileCollector(None, {"BLOCKS_AI_CRAWLERS"}) as c:
        assert await c._get("https://example.test/robots.txt") == robots   # its own file is always readable


# ── Scout ──


class FakeState:
    def __init__(self):
        self.actions = []

    async def log_action(self, action_type, agent, details=None):
        self.actions.append((action_type, agent, details))


def scout_with(config, net, monkeypatch, env=None):
    from types import SimpleNamespace
    monkeypatch.setattr(scout_mod, "public_http_client", site_client(net.handler))
    scout = scout_mod.Scout(brain=None, state=FakeState(), config=config, env=env or SimpleNamespace())
    return scout


def config_with(**sections):
    from types import SimpleNamespace
    return SimpleNamespace(icp=SimpleNamespace(titles=[], industries=[], geography=[]), **sections)


@pytest.mark.asyncio
async def test_scout_skips_a_disallowed_page_without_requesting_it(monkeypatch):
    net = Network({"https://example.test/team": PAGE, "https://example.test/about": PAGE},
                  robots="User-agent: *\nDisallow: /team\n")
    scout = scout_with(config_with(), net, monkeypatch)
    assert await scout._fetch("https://example.test/team", retries=1) is None
    assert (await scout._fetch("https://example.test/about", retries=1)).text == PAGE
    assert "https://example.test/team" not in net.fetched_pages()


@pytest.mark.asyncio
async def test_scout_asks_each_site_once_and_sends_an_honest_agent(monkeypatch):
    net = Network({"https://example.test/a": PAGE, "https://example.test/b": PAGE})
    scout = scout_with(config_with(), net, monkeypatch)
    await scout._fetch("https://example.test/a", retries=1)
    await scout._fetch("https://example.test/b", retries=1)
    assert sum(u.endswith("/robots.txt") for u, _ in net.requests) == 1
    assert {agent for _u, agent in net.requests} == {default_user_agent()}


@pytest.mark.asyncio
async def test_scout_api_calls_are_not_website_crawling(monkeypatch):
    net = Network({"https://api.search.tinyfish.ai/?query=x": '{"results": []}',
                   "https://api.search.tinyfish.ai?query=x": '{"results": []}'},
                  robots="User-agent: *\nDisallow: /\n")
    scout = scout_with(config_with(), net, monkeypatch)
    resp = await scout._fetch("https://api.search.tinyfish.ai?query=x", retries=1)
    assert resp is not None
    assert not any(u.endswith("/robots.txt") for u, _ in net.requests)
    # ...and says who it is, as for any other request
    assert {agent for _u, agent in net.requests} == {default_user_agent()}


@pytest.mark.asyncio
async def test_scout_with_respect_off_ignores_robots(monkeypatch):
    net = Network({"https://example.test/team": PAGE}, robots="User-agent: *\nDisallow: /\n")
    scout = scout_with(config_with(crawl=CrawlConfig(respect_robots=False)), net, monkeypatch)
    assert (await scout._fetch("https://example.test/team", retries=1)).text == PAGE


# ── The trainer's crawler ──


@pytest.mark.asyncio
async def test_the_trainer_crawler_skips_disallowed_pages(monkeypatch, capsys):
    net = Network({"https://example.test/": PAGE, "https://example.test/pricing": PAGE,
                   "https://example.test/about": PAGE},
                  robots="User-agent: *\nDisallow: /pricing\n")
    monkeypatch.setattr(trainer_mod, "public_http_client", site_client(net.handler))
    crawler = trainer_mod.FallbackCrawler()
    pages = await crawler.crawl("https://example.test/", max_pages=5)
    assert "https://example.test/pricing" not in net.fetched_pages()
    assert "https://example.test/pricing" in crawler.robots_skipped
    assert any(url.endswith("/about") for url in pages)
    assert "robots.txt" in capsys.readouterr().out
    assert {agent for _u, agent in net.requests} == {default_user_agent()}
