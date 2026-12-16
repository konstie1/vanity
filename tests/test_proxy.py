"""Behind the reverse proxy: Host names, Origin, forwarded headers and Secure cookies."""

from collections.abc import Iterator
from dataclasses import replace

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from starlette.requests import Request

from vanity.config import Settings
from vanity.web.app import create_app
from vanity.web.context import AppContext
from vanity.web.render import cookie_secure

PROXY = "192.0.2.10"
STRANGER = "203.0.113.7"
HOST = "vanity.example"
PARAMS = "/login/params"
BODY = {"login": "alice"}


def _proxied(ctx: AppContext) -> AppContext:
    settings = ctx.config.settings.model_copy(
        update={"allowed_hosts": f"{HOST},testserver", "trusted_proxy": PROXY}
    )
    return replace(ctx, config=replace(ctx.config, settings=settings))


@pytest.fixture
def behind_proxy(ctx: AppContext) -> AppContext:
    return _proxied(ctx)


def _client(ctx: AppContext, address: str) -> Iterator[TestClient]:
    with TestClient(create_app(ctx), base_url=f"http://{HOST}", client=(address, 40000)) as client:
        yield client


@pytest.fixture
def via_proxy(behind_proxy: AppContext) -> Iterator[TestClient]:
    yield from _client(behind_proxy, PROXY)


@pytest.fixture
def direct(behind_proxy: AppContext) -> Iterator[TestClient]:
    yield from _client(behind_proxy, STRANGER)


def test_unknown_host_is_refused(client: TestClient) -> None:
    assert client.get("/login", headers={"host": "evil.example"}).status_code == 400
    assert client.get("/login").status_code == 200
    # The container healthcheck calls by address.
    assert client.get("/health", headers={"host": "127.0.0.1:8000"}).status_code == 200


def test_foreign_origin_is_refused(client: TestClient) -> None:
    for origin in ("http://evil.example", "https://testserver", "null"):
        response = client.post(PARAMS, json=BODY, headers={"origin": origin})
        assert response.status_code == 403, origin
    ok = client.post(PARAMS, json=BODY, headers={"origin": "http://testserver"})
    assert ok.status_code == 200


def test_forwarded_proto_is_believed_from_the_proxy_only(
    via_proxy: TestClient, direct: TestClient
) -> None:
    https = {"origin": f"https://{HOST}", "x-forwarded-proto": "https"}
    assert via_proxy.post(PARAMS, json=BODY, headers=https).status_code == 200
    # The same headers from anyone else: the scheme stays http, so the https Origin is foreign.
    assert direct.post(PARAMS, json=BODY, headers=https).status_code == 403
    plain = {"origin": f"http://{HOST}", "x-forwarded-proto": "https"}
    assert direct.post(PARAMS, json=BODY, headers=plain).status_code == 200


def test_rebinding_host_through_the_proxy_is_refused(via_proxy: TestClient) -> None:
    response = via_proxy.get("/login", headers={"host": "attacker.example"})
    assert response.status_code == 400


def _request(scheme: str) -> Request:
    return Request({"type": "http", "scheme": scheme, "headers": [], "path": "/", "server": None})


def test_cookies_are_secure_over_https(ctx: AppContext) -> None:
    assert ctx.config.settings.mode == "dev"
    assert cookie_secure(_request("https"), ctx)
    assert not cookie_secure(_request("http"), ctx)


def test_settings_refuse_wildcards() -> None:
    base = {"mode": "dev", "allowed_hosts": "vanity.example"}
    for bad in ({"trusted_proxy": "*"}, {"allowed_hosts": "*"}, {"allowed_hosts": ""}):
        with pytest.raises(ValidationError):
            Settings.model_validate({**base, **bad})
    ok = Settings.model_validate({**base, "trusted_proxy": "192.0.2.0/24"})
    assert ok.trusted_proxy == "192.0.2.0/24"
