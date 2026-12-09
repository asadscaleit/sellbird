"""Routes only the person may call: a second lock behind agent_policy.

``agent_policy.AgentPolicy`` already refuses the agent's key, and a browser pane
the agent opened, everything outside their allowlists. This is the same rule on
the route itself (``dependencies=OWNER_ONLY``), so a route stays the person's
alone even if that middleware is ever missing from a stack, and so a test can
read, from the route table, which routes are protected.

A request whose principal is not set (a server that runs Sellbird for someone
else and signs its users in itself) is the person: only the dashboard's own
guard names the agent, a pane or a card.
"""

from __future__ import annotations

from fastapi import Depends, Request
from fastapi.responses import JSONResponse

from sellbird import agent_policy

NOT_THE_PERSON = ("agent", "pane", "card", "nobody")


class OwnerOnly(Exception):
    """A route the person alone may use was called by their agent or a pane."""

    def __init__(self, principal: str):
        super().__init__(principal)
        self.principal = principal


def is_owner(request: Request) -> bool:
    return getattr(request.state, "principal", "user") not in NOT_THE_PERSON


def owner_refusal(request: Request) -> JSONResponse | None:
    """The 403 to return from a route that is the person's alone for some
    inputs only, or None when the caller is the person."""
    if is_owner(request):
        return None
    return refusal_for(getattr(request.state, "principal", ""))


def refusal_for(principal: str) -> JSONResponse:
    payload = agent_policy.PANE_ONLY if principal == "pane" else agent_policy.USER_ONLY
    return JSONResponse(payload, status_code=403)


async def owner_only(request: Request) -> None:
    if not is_owner(request):
        raise OwnerOnly(getattr(request.state, "principal", ""))


OWNER_ONLY = [Depends(owner_only)]


def protects(route) -> bool:
    """Whether a FastAPI route carries the owner-only dependency."""
    return any(getattr(d, "dependency", None) is owner_only
               for d in getattr(route, "dependencies", []) or [])
