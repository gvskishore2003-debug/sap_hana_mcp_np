"""Deployable read-only MCP server for SAP S/4HANA OData V2 APIs."""

from __future__ import annotations

import asyncio
import collections
import json
import logging
import sys
import time
from collections.abc import Awaitable, Callable
from contextlib import asynccontextmanager
from typing import Any

from dotenv import load_dotenv
from mcp.server.fastmcp import FastMCP

from .client import SAPClientError, SAPODataClient
from .config import ConfigError, SAPConfig

logger = logging.getLogger("sap_s4hana_mcp")


class SlidingWindowRateLimiter:
    """Simple per-process sliding-window rate limiter (requests per 60 seconds)."""

    def __init__(self, max_per_minute: int) -> None:
        self.max_per_minute = max(1, max_per_minute)
        self._timestamps: collections.deque[float] = collections.deque()
        self._lock = asyncio.Lock()

    async def allow(self) -> bool:
        now = time.monotonic()
        cutoff = now - 60.0
        async with self._lock:
            while self._timestamps and self._timestamps[0] <= cutoff:
                self._timestamps.popleft()
            if len(self._timestamps) >= self.max_per_minute:
                return False
            self._timestamps.append(now)
            return True


def _configure_logging(level_name: str) -> None:
    """Log strictly to stderr so stdout remains clean for MCP stdio transport."""
    level = getattr(logging, level_name.upper(), logging.INFO)
    logging.basicConfig(
        level=level,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
        stream=sys.stderr,
        force=True,
    )


def _audit_log(tool: str, status: str, duration_ms: float, details: dict[str, Any]) -> None:
    """Emit a structured audit event without credentials or response payloads."""
    event = {
        "event": "mcp_tool_call",
        "tool": tool,
        "status": status,
        "duration_ms": round(duration_ms, 2),
        "params": details,
    }
    logger.info("%s", json.dumps(event, sort_keys=True))


def create_server(
    config: SAPConfig | None = None,
    *,
    client: SAPODataClient | None = None,
) -> FastMCP:
    """Construct and configure the FastMCP server instance."""
    cfg = config if config is not None else SAPConfig.from_env()
    sap_client = client if client is not None else SAPODataClient(cfg)
    limiter = SlidingWindowRateLimiter(cfg.rate_limit_per_min)
    owns_client = client is None

    @asynccontextmanager
    async def lifespan(_app: FastMCP):
        try:
            yield
        finally:
            if owns_client:
                await sap_client.aclose()

    mcp = FastMCP(
        name="sap-s4hana-mcp",
        instructions=(
            "Read-only access to approved SAP S/4HANA OData V2 APIs "
            "(Business Partners, Customers, Sales Orders, Purchase Orders, and Products). "
            "Write/modify operations are intentionally disabled."
        ),
        host=cfg.host,
        port=cfg.port,
        lifespan=lifespan,
    )

    async def _run_tool(
        tool_name: str,
        params_for_log: dict[str, Any],
        action: Callable[[], Awaitable[Any]],
    ) -> dict[str, Any]:
        started = time.monotonic()
        if not await limiter.allow():
            _audit_log(tool_name, "rate_limited", (time.monotonic() - started) * 1000, params_for_log)
            return {
                "ok": False,
                "error": f"Rate limit exceeded ({cfg.rate_limit_per_min} calls/minute).",
                "hint": "Wait briefly before retrying or adjust MCP_RATE_LIMIT_PER_MIN.",
            }

        try:
            data = await action()
            _audit_log(tool_name, "ok", (time.monotonic() - started) * 1000, params_for_log)
            return {"ok": True, "data": data}
        except SAPClientError as exc:
            _audit_log(tool_name, "error", (time.monotonic() - started) * 1000, params_for_log)
            return {"ok": False, **exc.to_dict()}
        except Exception as exc:
            logger.exception("Unexpected error in tool %s", tool_name)
            _audit_log(tool_name, "unexpected_error", (time.monotonic() - started) * 1000, params_for_log)
            return {"ok": False, "error": f"Unexpected internal error: {type(exc).__name__}"}

    @mcp.tool()
    async def health_check() -> dict[str, Any]:
        """Check MCP server configuration and verify live connectivity to SAP S/4HANA."""
        result = await _run_tool("health_check", {}, sap_client.probe_connectivity)
        result["config"] = cfg.redacted_summary()
        return result

    @mcp.tool()
    async def get_business_partners(
        top: int = 10,
        search: str = "",
        category: str = "",
    ) -> dict[str, Any]:
        """Retrieve a list of SAP S/4HANA business partners.

        Args:
            top: Maximum number of records to return (1 to SAP_MAX_RESULTS).
            search: Optional substring filter matched against BusinessPartnerFullName.
            category: Optional SAP category ('1' = person, '2' = organization, '3' = group).
        """
        return await _run_tool(
            "get_business_partners",
            {"top": top, "has_search": bool(search.strip()), "category": category.strip()},
            lambda: sap_client.get_business_partners(top=top, search=search, category=category),
        )

    @mcp.tool()
    async def get_business_partner(business_partner_id: str) -> dict[str, Any]:
        """Retrieve master details for a single SAP business partner by ID (e.g. '1000001')."""
        return await _run_tool(
            "get_business_partner",
            {"business_partner_id": business_partner_id.strip()},
            lambda: sap_client.get_business_partner(business_partner_id),
        )

    @mcp.tool()
    async def get_customer(customer_id: str) -> dict[str, Any]:
        """Retrieve SAP customer master details from A_Customer by customer number (e.g. '1000001')."""
        return await _run_tool(
            "get_customer",
            {"customer_id": customer_id.strip()},
            lambda: sap_client.get_customer(customer_id),
        )

    @mcp.tool()
    async def get_sales_orders(
        top: int = 10,
        sold_to_party: str = "",
        overall_status: str = "",
    ) -> dict[str, Any]:
        """Retrieve recent SAP sales orders, optionally filtered by customer or process status.

        Args:
            top: Maximum number of sales orders to return.
            sold_to_party: Optional customer ID filter.
            overall_status: Optional OverallSDProcessStatus code (e.g. 'A', 'B', 'C').
        """
        return await _run_tool(
            "get_sales_orders",
            {
                "top": top,
                "sold_to_party": sold_to_party.strip(),
                "overall_status": overall_status.strip(),
            },
            lambda: sap_client.get_sales_orders(
                top=top,
                sold_to_party=sold_to_party,
                overall_status=overall_status,
            ),
        )

    @mcp.tool()
    async def get_purchase_orders(
        top: int = 10,
        supplier: str = "",
    ) -> dict[str, Any]:
        """Retrieve recent SAP purchase orders, optionally filtered by supplier ID (e.g. '100001')."""
        return await _run_tool(
            "get_purchase_orders",
            {"top": top, "supplier": supplier.strip()},
            lambda: sap_client.get_purchase_orders(top=top, supplier=supplier),
        )

    @mcp.tool()
    async def get_product(product_id: str) -> dict[str, Any]:
        """Retrieve SAP product/material master details by material number (e.g. 'M100')."""
        return await _run_tool(
            "get_product",
            {"product_id": product_id.strip()},
            lambda: sap_client.get_product(product_id),
        )

    return mcp


def main() -> None:
    """Entrypoint for running the SAP S/4HANA MCP server."""
    load_dotenv()
    try:
        cfg = SAPConfig.from_env()
    except ConfigError as exc:
        _configure_logging("ERROR")
        logger.error("Configuration error: %s", exc)
        sys.exit(2)

    _configure_logging(cfg.log_level)
    logger.info("Starting sap-s4hana-mcp (%s)", json.dumps(cfg.redacted_summary(), sort_keys=True))
    server = create_server(cfg)
    server.run(transport=cfg.transport)


if __name__ == "__main__":
    main()
