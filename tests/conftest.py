"""Shared fixtures: a scriptable fake WAF API on httpx.MockTransport."""

from __future__ import annotations

import json
from collections.abc import Callable
from typing import Any

import httpx
import pytest

from waf_assets.api import Credentials, Logger, WafClient

AUTH_URL = "https://auth.test/login"
GQL_URL = "https://gql.test/graphql"


class FakeApi:
    """Routes GraphQL requests to per-operation handlers.

    A handler gets the variables and returns either a dict (sent as
    {"data": ...}), an httpx.Response, or raises an httpx exception."""

    def __init__(self) -> None:
        self.handlers: dict[str, Callable[[dict], Any]] = {}
        self.calls: list[tuple[str, dict]] = []
        self.logins = 0
        self.login_response: Callable[[], httpx.Response] = lambda: httpx.Response(200, json={"data": {"token": f"t{self.logins}", "expiresIn": 1800}})

    def on(self, op: str, handler: Callable[[dict], Any] | Any) -> None:
        self.handlers[op] = handler if callable(handler) else (lambda _v, h=handler: h)

    def ops(self) -> list[str]:
        return [op for op, _ in self.calls]

    def __call__(self, request: httpx.Request) -> httpx.Response:
        if str(request.url) == AUTH_URL:
            self.logins += 1
            return self.login_response()
        body = json.loads(request.content)
        op, variables = body["operationName"], body.get("variables") or {}
        self.calls.append((op, variables))
        handler = self.handlers.get(op)
        if handler is None:
            return httpx.Response(200, json={"errors": [{"message": f"unhandled operation {op}"}]})
        out = handler(variables)
        if isinstance(out, httpx.Response):
            return out
        return httpx.Response(200, json={"data": out})


@pytest.fixture
def api() -> FakeApi:
    return FakeApi()


@pytest.fixture
def sleeps() -> list[float]:
    return []


@pytest.fixture
def make_client(api: FakeApi, sleeps: list[float]):
    def make(**kw: Any) -> WafClient:
        return WafClient(
            Credentials(AUTH_URL, "id", "secret"),
            graphql_url=GQL_URL,
            logger=Logger(None),
            transport=httpx.MockTransport(api),
            sleep=sleeps.append,
            **kw,
        )

    return make
