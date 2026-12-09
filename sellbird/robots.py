"""robots.txt for the websites Sellbird reads, as RFC 9309 describes it.

Sellbird visits a business's own site (its homepage, team, about and careers
pages) to find who runs it and what they use. A site's ``robots.txt`` says which
of those pages it does not want automated readers on, so every page fetch asks
here first:

- the file is fetched once per site (scheme, host and port) and kept for 24
  hours; the fetch itself is never subject to the rules it fetches;
- 2xx: the rules apply. 4xx other than 429 ("unavailable", including no file at
  all): the site has stated no limits, so every page is allowed. 5xx, 429 or a
  failed connection ("unreachable"): nothing is read from that site until it
  answers (retried after 30 minutes), because it may be refusing us;
- rules are grouped by ``User-agent``. The group naming Sellbird (product token
  ``sellbird``) wins over ``*``; within it the longest matching path wins and
  Allow beats Disallow on a tie, with ``*`` and ``$`` as wildcards;
- ``Crawl-delay`` is honoured, up to ``max_crawl_delay`` seconds, between two
  requests to the same site;
- a page that is skipped is counted per site (``blocked``) and logged once, so a
  site that was left alone reads as that and not as an empty site.

``respect_robots: false`` under ``crawl:`` in sellbird.yaml turns the checks off.
The fetches of API services Sellbird calls on purpose (search APIs, job-board
feeds, geocoders) are not website crawling and don't come through here.
"""

from __future__ import annotations

import asyncio
import logging
import time
from dataclasses import dataclass, field
from urllib.parse import unquote, urlsplit

logger = logging.getLogger("sellbird.robots")

PRODUCT_TOKEN = "sellbird"
MAX_ROBOTS_BYTES = 500 * 1024        # RFC 9309: parse at least 500 KiB, ignore the rest
FOUND_TTL = 24 * 3600                # RFC 9309: don't use a cached file past 24 hours
UNREACHABLE_TTL = 30 * 60            # try again later when the site didn't answer
DEFAULT_MAX_CRAWL_DELAY = 10.0


def default_user_agent() -> str:
    """The honest identity Sellbird crawls under: the tool, its version and where
    it lives, so a site owner can see who is reading their pages."""
    try:
        from importlib.metadata import version
        number = version("sellbird")
    except Exception:
        number = "0"
    return (f"Sellbird/{number} (open-source sales agent; "
            "+https://github.com/ethanplusai/sellbird)")


@dataclass
class _Group:
    agents: list[str] = field(default_factory=list)
    rules: list[tuple[bool, str]] = field(default_factory=list)    # (allow, path pattern)
    crawl_delay: float | None = None


@dataclass
class Rules:
    """What one site's robots.txt says about us."""

    groups: list[_Group] = field(default_factory=list)
    # "unreachable": the file couldn't be read, so nothing may be fetched for now.
    disallow_all: bool = False

    def _group_for(self, token: str) -> tuple[list[tuple[bool, str]], float | None]:
        token = token.lower()
        named = [g for g in self.groups if any(a == token for a in g.agents)]
        chosen = named or [g for g in self.groups if "*" in g.agents]
        rules = [rule for g in chosen for rule in g.rules]
        delays = [g.crawl_delay for g in chosen if g.crawl_delay is not None]
        return rules, (max(delays) if delays else None)

    def allowed(self, url: str, token: str = PRODUCT_TOKEN) -> bool:
        if self.disallow_all:
            return False
        parts = urlsplit(url)
        target = _normalise(parts.path or "/") + (("?" + _normalise(parts.query)) if parts.query else "")
        if parts.path == "/robots.txt":
            return True
        rules, _ = self._group_for(token)
        best_len, best_allow = -1, True
        for allow, pattern in rules:
            if not pattern:
                continue                      # "Disallow:" with nothing after it allows everything
            if _matches(pattern, target):
                length = len(pattern.rstrip("$"))
                if length > best_len or (length == best_len and allow):
                    best_len, best_allow = length, allow
        return best_allow

    def crawl_delay(self, token: str = PRODUCT_TOKEN) -> float:
        return self._group_for(token)[1] or 0.0


def _normalise(text: str) -> str:
    """Compare percent-encoded and plain spellings of a path alike."""
    return unquote(text)


MAX_PATTERN_CHARS = 1024      # a real rule is a path; a longer one is cut, not trusted
MAX_TARGET_CHARS = 8192


def _matches(pattern: str, target: str) -> bool:
    """Whether a rule's path pattern matches the start of ``target``: ``*`` is any
    run of characters and a final ``$`` anchors the end.

    Not a regular expression on purpose. The pattern comes from the site, and a
    regex built from many ``*`` backtracks catastrophically (a few dozen of them
    stalled the whole crawl). Here each piece between the stars is found once,
    leftmost, which is both correct for star-only globs and linear in the target
    for each piece."""
    pattern = _normalise(pattern)[:MAX_PATTERN_CHARS]
    target = target[:MAX_TARGET_CHARS]
    anchored = pattern.endswith("$")
    if anchored:
        pattern = pattern[:-1]
    first, *rest = pattern.split("*")
    if not target.startswith(first):
        return False
    position = len(first)
    if not rest:                                   # no wildcard at all
        return len(target) == position if anchored else True
    *middle, last = rest
    for piece in middle:
        found = target.find(piece, position)
        if found < 0:
            return False
        position = found + len(piece)
    if anchored:                                   # the last piece must end the target
        return len(target) - len(last) >= position and target.endswith(last)
    return target.find(last, position) >= 0        # an unanchored rule ends in an implicit *


def parse(text: str) -> Rules:
    """The rules in a robots.txt body. Unknown lines, comments and bad values are
    ignored, as the RFC says; a malformed file therefore allows what it can't
    be read as forbidding."""
    rules = Rules()
    group: _Group | None = None
    in_agents = False
    for raw in (text or "")[:MAX_ROBOTS_BYTES].replace("﻿", "").splitlines():
        line = raw.split("#", 1)[0].strip()
        if ":" not in line:
            continue
        name, _, value = line.partition(":")
        name, value = name.strip().lower(), value.strip()
        if name == "user-agent":
            if not in_agents or group is None:
                group = _Group()
                rules.groups.append(group)
            group.agents.append(value.lower())
            in_agents = True
            continue
        in_agents = False
        if group is None:
            continue
        if name in ("allow", "disallow"):
            group.rules.append((name == "allow", value))
        elif name == "crawl-delay":
            try:
                delay = float(value)
            except ValueError:
                continue
            if delay >= 0:
                group.crawl_delay = delay
    return rules


@dataclass
class Fetched:
    """One robots.txt answer. ``status`` is None when no answer came at all."""

    status: int | None
    text: str = ""


def _origin(url: str) -> str:
    parts = urlsplit(url)
    return f"{parts.scheme.lower()}://{parts.netloc.lower()}"


def _rules_for(fetched: Fetched) -> tuple[Rules, float, str]:
    """(rules, seconds to keep them, plain reason) for one answer."""
    status = fetched.status
    if status is None or status == 429 or status >= 500:
        return Rules(disallow_all=True), UNREACHABLE_TTL, "its robots.txt could not be read"
    if 200 <= status < 300:
        return parse(fetched.text), FOUND_TTL, ""
    return Rules(), FOUND_TTL, ""          # 3xx not followed, 4xx: no limits stated


class RobotsPolicy:
    """Asks a site's robots.txt before a page is fetched.

    ``fetch`` is an async function taking a robots.txt URL and returning a
    ``Fetched``; the caller supplies it so the request goes through the same
    network boundary (and identity) as every other page.
    """

    def __init__(self, fetch, *, enabled: bool = True, token: str = PRODUCT_TOKEN,
                 max_crawl_delay: float = DEFAULT_MAX_CRAWL_DELAY,
                 clock=time.monotonic, sleep=asyncio.sleep):
        self._fetch = fetch
        self.enabled = enabled
        self.token = token
        self.max_crawl_delay = max(0.0, float(max_crawl_delay))
        self._clock, self._sleep = clock, sleep
        self._cache: dict[str, tuple[Rules, float, str]] = {}      # origin -> (rules, expires, why)
        self._locks: dict[str, asyncio.Lock] = {}
        self._last_request: dict[str, float] = {}
        self.blocked: dict[str, list[str]] = {}                    # host -> paths left alone

    async def _rules(self, origin: str) -> tuple[Rules, str]:
        now = self._clock()
        cached = self._cache.get(origin)
        if cached and cached[1] > now:
            return cached[0], cached[2]
        lock = self._locks.setdefault(origin, asyncio.Lock())
        async with lock:
            cached = self._cache.get(origin)
            if cached and cached[1] > self._clock():
                return cached[0], cached[2]
            try:
                fetched = await self._fetch(f"{origin}/robots.txt")
            except Exception as e:          # a failed fetch is "unreachable", never "allowed"
                logger.debug("robots.txt fetch for %s failed: %s", origin, e)
                fetched = Fetched(None)
            rules, ttl, why = _rules_for(fetched)
            self._cache[origin] = (rules, self._clock() + ttl, why)
            return rules, why

    async def permit(self, url: str) -> bool:
        """True when ``url`` may be fetched now. Waits out a Crawl-delay first.
        A page the site disallows is counted in ``blocked`` and logged once."""
        if not self.enabled:
            return True
        parts = urlsplit(url)
        if parts.scheme not in ("http", "https") or not parts.netloc:
            return True                      # not a website page: nothing to ask
        if parts.path == "/robots.txt":
            return True
        origin = _origin(url)
        rules, why = await self._rules(origin)
        if not rules.allowed(url, self.token):
            host = parts.hostname or origin
            seen = self.blocked.setdefault(host, [])
            if not seen:
                logger.info("robots: leaving %s alone (%s)", host,
                            why or "its robots.txt disallows this page for Sellbird")
            if len(seen) < 50:
                seen.append(parts.path or "/")
            return False
        delay = min(rules.crawl_delay(self.token), self.max_crawl_delay)
        if delay > 0:
            await self._wait_turn(origin, delay)
        return True

    async def _wait_turn(self, origin: str, delay: float) -> None:
        lock = self._locks.setdefault(f"{origin}#delay", asyncio.Lock())
        async with lock:
            last = self._last_request.get(origin)
            if last is not None:
                remaining = delay - (self._clock() - last)
                if remaining > 0:
                    await self._sleep(remaining)
            self._last_request[origin] = self._clock()

    def summary(self) -> dict[str, int]:
        """How many pages were left alone, by site."""
        return {host: len(paths) for host, paths in self.blocked.items()}
