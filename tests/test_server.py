from __future__ import annotations

import json
import pytest
import httpx

from sap_s4hana_mcp.client import (
    SAPClientError,
    SAPODataClient,
    escape_odata_string,
    validate_sap_id,
)
from sap_s4hana_mcp.config import ConfigError, SAPConfig
from sap_s4hana_mcp.server import SlidingWindowRateLimiter, create_server


def _basic_config(**overrides) -> SAPConfig:
    defaults = dict(
        base_url="https://s4.example.com:44300",
        client="100",
        auth_mode="basic",
        username="MCP_S4_USER",
        password="secret",
        rate_limit_per_min=60,
    )
    defaults.update(overrides)
    cfg = SAPConfig(**defaults)
    cfg.validate()
    return cfg


def test_config_from_env_valid_basic():
    cfg = SAPConfig.from_env(
        {
            "SAP_URL": "https://s4.example.com:44300/",
            "SAP_CLIENT": "100",
            "SAP_AUTH_MODE": "basic",
            "SAP_USER": "MCP_S4_USER",
            "SAP_PASSWORD": "pw",
            "SAP_ALLOWED_APIS": "API_BUSINESS_PARTNER",
        }
    )
    assert cfg.base_url == "https://s4.example.com:44300"
    assert cfg.allowed_apis == frozenset({"API_BUSINESS_PARTNER"})
    summary = cfg.redacted_summary()
    assert "password" not in json.dumps(summary).lower()


def test_config_rejects_missing_oauth_fields():
    with pytest.raises(ConfigError, match="SAP_OAUTH_TOKEN_URL"):
        SAPConfig.from_env(
            {
                "SAP_URL": "https://s4.example.com:44300",
                "SAP_AUTH_MODE": "oauth2",
            }
        )


def test_config_rejects_unknown_api():
    with pytest.raises(ConfigError, match="Unsupported services"):
        SAPConfig.from_env(
            {
                "SAP_URL": "https://s4.example.com:44300",
                "SAP_USER": "u",
                "SAP_PASSWORD": "p",
                "SAP_ALLOWED_APIS": "API_BUSINESS_PARTNER,Z_CUSTOM_SQL",
            }
        )


def test_escape_and_validate_sap_id():
    assert escape_odata_string("O'Reilly") == "O''Reilly"
    assert validate_sap_id("1000001", "customer_id") == "1000001"
    with pytest.raises(SAPClientError):
        validate_sap_id("../etc/passwd", "customer_id")
    with pytest.raises(SAPClientError):
        validate_sap_id("100' or 1 eq 1", "customer_id")


async def test_business_partners_passes_sap_client_and_strips_metadata():
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request)
        return httpx.Response(
            200,
            json={
                "d": {
                    "results": [
                        {
                            "__metadata": {"uri": "https://internal"},
                            "BusinessPartner": "1000001",
                            "BusinessPartnerFullName": "Acme Corp",
                            "to_BusinessPartnerAddress": {"__deferred": {"uri": "https://deferred"}},
                        }
                    ]
                }
            },
        )

    client = SAPODataClient(_basic_config(), transport=httpx.MockTransport(handler))
    try:
        rows = await client.get_business_partners(top=5, search="Acme's", category="2")
    finally:
        await client.aclose()

    assert len(rows) == 1
    assert rows[0] == {"BusinessPartner": "1000001", "BusinessPartnerFullName": "Acme Corp"}
    assert "__metadata" not in rows[0]
    assert "to_BusinessPartnerAddress" not in rows[0]

    req = seen[0]
    assert req.url.path == "/sap/opu/odata/sap/API_BUSINESS_PARTNER/A_BusinessPartner"
    assert req.url.params["sap-client"] == "100"
    assert req.url.params["$format"] == "json"
    assert req.url.params["$top"] == "5"
    assert "substringof('Acme''s',BusinessPartnerFullName)" in req.url.params["$filter"]
    assert req.headers["Authorization"].startswith("Basic ")


async def test_allowlist_blocks_disabled_service():
    called = False

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal called
        called = True
        return httpx.Response(200, json={"d": {"results": []}})

    cfg = _basic_config(allowed_apis=frozenset({"API_BUSINESS_PARTNER"}))
    client = SAPODataClient(cfg, transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(SAPClientError, match="disabled by SAP_ALLOWED_APIS"):
            await client.get_sales_orders(top=5)
    finally:
        await client.aclose()
    assert not called


async def test_oauth2_caches_and_refreshes_on_401():
    token_calls = 0
    api_calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal token_calls, api_calls
        if request.url.path == "/oauth/token":
            token_calls += 1
            return httpx.Response(
                200,
                json={"access_token": f"tok-{token_calls}", "expires_in": 3600},
            )
        api_calls += 1
        auth = request.headers.get("Authorization")
        if api_calls == 2 and auth == "Bearer tok-1":
            return httpx.Response(401, json={"error": {"message": {"value": "Expired token"}}})
        return httpx.Response(200, json={"d": {"Customer": "1000001", "CustomerName": "Test Customer"}})

    cfg = SAPConfig(
        base_url="https://s4.example.com:44300",
        client="100",
        auth_mode="oauth2",
        oauth_token_url="https://s4.example.com:44300/oauth/token",
        oauth_client_id="cid",
        oauth_client_secret="csecret",
    )
    cfg.validate()

    client = SAPODataClient(cfg, transport=httpx.MockTransport(handler))
    try:
        first = await client.get_customer("1000001")
        second = await client.get_customer("1000001")
    finally:
        await client.aclose()

    assert first["Customer"] == "1000001"
    assert second["Customer"] == "1000001"
    assert token_calls == 2
    assert api_calls == 3


async def test_http_403_maps_to_sap_hint():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(403, json={"error": {"message": {"value": "No authorization"}}})

    client = SAPODataClient(_basic_config(), transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(SAPClientError) as exc_info:
            await client.get_product("M100")
    finally:
        await client.aclose()

    assert exc_info.value.status_code == 403
    assert "SU53" in (exc_info.value.hint or "")


async def test_rate_limiter_enforces_limit():
    limiter = SlidingWindowRateLimiter(max_per_minute=2)
    assert await limiter.allow() is True
    assert await limiter.allow() is True
    assert await limiter.allow() is False


async def test_mcp_server_exposes_all_tools_and_executes_call():
    def handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            json={"d": {"BusinessPartner": "1000001", "BusinessPartnerFullName": "Example Customer"}},
        )

    cfg = _basic_config()
    sap_client = SAPODataClient(cfg, transport=httpx.MockTransport(handler))
    server = create_server(cfg, client=sap_client)
    try:
        tools = await server.list_tools()
        tool_names = {t.name for t in tools}
        assert tool_names == {
            "health_check",
            "get_business_partners",
            "get_business_partner",
            "get_customer",
            "get_sales_orders",
            "get_purchase_orders",
            "get_product",
        }

        _content, structured = await server.call_tool("get_business_partner", {"business_partner_id": "1000001"})
        assert structured["ok"] is True
        assert structured["data"]["BusinessPartner"] == "1000001"
    finally:
        await sap_client.aclose()
