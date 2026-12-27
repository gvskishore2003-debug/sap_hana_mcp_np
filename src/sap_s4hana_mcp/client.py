"""Async read-only SAP Gateway OData V2 client with security controls."""

from __future__ import annotations

import asyncio
import logging
import re
import time
from typing import Any
from urllib.parse import quote

import httpx

from .config import SAPConfig

logger = logging.getLogger(__name__)

ODATA_BASE_PATH = "/sap/opu/odata/sap"
_SAFE_IDENTIFIER_RE = re.compile(r"^[A-Za-z0-9._/\-]{1,40}$")


class SAPClientError(RuntimeError):
    """Structured error returned to MCP tool callers without leaking secrets."""

    def __init__(self, message: str, *, status_code: int | None = None, hint: str | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.status_code = status_code
        self.hint = hint

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"error": self.message}
        if self.status_code is not None:
            payload["status_code"] = self.status_code
        if self.hint:
            payload["hint"] = self.hint
        return payload


def escape_odata_string(value: str) -> str:
    """Escape single quotes for OData V2 string literals."""
    return value.replace("'", "''")


def validate_sap_id(value: str, field_name: str) -> str:
    """Validate SAP key identifiers to block path traversal and unexpected characters."""
    cleaned = value.strip()
    if not cleaned:
        raise SAPClientError(f"{field_name} must not be empty.")
    if ".." in cleaned or cleaned.startswith("/") or cleaned.endswith("/") or "//" in cleaned:
        raise SAPClientError(f"Invalid {field_name}: path traversal sequences are not allowed.")
    if not _SAFE_IDENTIFIER_RE.fullmatch(cleaned):
        raise SAPClientError(
            f"Invalid {field_name}: only alphanumeric characters and . _ - / are allowed (max 40 chars)."
        )
    return cleaned


def _http_error_hint(status_code: int) -> str:
    hints = {
        401: "Authentication failed. Verify SAP_USER/SAP_PASSWORD or OAuth credentials and user lock status (SU01).",
        403: "Authorization denied. Check missing authorizations with SU53/STAUTHTRACE and update PFCG role.",
        404: "Resource or service not found. Verify activation in /IWFND/MAINT_SERVICE, SICF, and entity/key value.",
        429: "SAP Gateway or API Gateway rate limit exceeded. Retry shortly.",
        500: "SAP Gateway or backend error. Inspect /IWFND/ERROR_LOG and /IWBEP/ERROR_LOG.",
        502: "Upstream SAP Gateway/proxy error. Check network path and SMICM status.",
        503: "SAP service unavailable. Verify ICF node status and system availability.",
        504: "SAP Gateway timeout. Narrow the query with filters or lower top.",
    }
    return hints.get(status_code, "Check SAP Gateway logs (/IWFND/ERROR_LOG) for details.")


def _extract_sap_error_message(response: httpx.Response) -> str:
    """Extract a concise error message from standard SAP OData JSON error payloads."""
    try:
        data = response.json()
        err = data.get("error", {}) if isinstance(data, dict) else {}
        msg = err.get("message", {}) if isinstance(err, dict) else {}
        if isinstance(msg, dict) and msg.get("value"):
            return str(msg["value"])[:300]
        if isinstance(msg, str) and msg:
            return msg[:300]
    except Exception:
        pass
    return f"SAP Gateway returned HTTP {response.status_code}"


class SAPODataClient:
    """Read-only SAP Gateway OData V2 client supporting Basic, OAuth2, and mTLS auth."""

    def __init__(
        self,
        config: SAPConfig,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self.config = config
        self._transport = transport
        self._client: httpx.AsyncClient | None = None
        self._token_lock = asyncio.Lock()
        self._oauth_token: str | None = None
        self._oauth_expires_at: float = 0.0

        if not config.verify_tls:
            logger.warning("SAP_VERIFY_TLS is disabled; only use this in isolated development environments.")

    def _build_client(self) -> httpx.AsyncClient:
        auth: httpx.Auth | None = None
        if self.config.auth_mode == "basic":
            auth = httpx.BasicAuth(self.config.username, self.config.password)

        return httpx.AsyncClient(
            base_url=self.config.base_url,
            auth=auth,
            verify=self.config.tls_verify_option(),
            cert=self.config.cert_option(),
            timeout=httpx.Timeout(self.config.timeout_seconds),
            headers={"Accept": "application/json"},
            follow_redirects=False,
            transport=self._transport,
        )

    async def _get_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            self._client = self._build_client()
        return self._client

    async def aclose(self) -> None:
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    async def _get_oauth_token(self, client: httpx.AsyncClient, *, force_refresh: bool = False) -> str:
        async with self._token_lock:
            now = time.monotonic()
            if not force_refresh and self._oauth_token and now < self._oauth_expires_at:
                return self._oauth_token

            data: dict[str, str] = {"grant_type": "client_credentials"}
            if self.config.oauth_scope:
                data["scope"] = self.config.oauth_scope

            try:
                response = await client.post(
                    self.config.oauth_token_url,
                    data=data,
                    auth=(self.config.oauth_client_id, self.config.oauth_client_secret),
                    headers={"Accept": "application/json"},
                )
            except httpx.HTTPError as exc:
                raise SAPClientError(
                    f"Failed to acquire OAuth 2.0 token: {type(exc).__name__}",
                    hint="Verify SAP_OAUTH_TOKEN_URL, network connectivity, and TLS trust (STRUST/CA bundle).",
                ) from exc

            if response.status_code >= 400:
                raise SAPClientError(
                    f"OAuth 2.0 token request failed with HTTP {response.status_code}",
                    status_code=response.status_code,
                    hint="Verify SAP_OAUTH_CLIENT_ID, SAP_OAUTH_CLIENT_SECRET, and SAP_OAUTH_SCOPE.",
                )

            try:
                payload = response.json()
                access_token = str(payload["access_token"])
                expires_in = int(payload.get("expires_in", 300))
            except (KeyError, ValueError, TypeError) as exc:
                raise SAPClientError("OAuth 2.0 token endpoint returned an invalid payload.") from exc

            refresh_buffer = min(30, max(5, expires_in // 10))
            self._oauth_token = access_token
            self._oauth_expires_at = time.monotonic() + max(10, expires_in - refresh_buffer)
            return access_token

    def _ensure_service_allowed(self, service_name: str) -> None:
        if service_name not in self.config.allowed_apis:
            raise SAPClientError(
                f"SAP OData service {service_name!r} is disabled by SAP_ALLOWED_APIS.",
                hint=f"Allowed services: {', '.join(sorted(self.config.allowed_apis))}",
            )

    def _clamp_top(self, top: int) -> int:
        if top < 1:
            return 1
        return min(top, self.config.max_results)

    async def get(
        self,
        service_name: str,
        path: str,
        *,
        params: dict[str, str] | None = None,
    ) -> Any:
        """Execute an allowlisted read-only OData V2 GET request and return parsed JSON."""
        self._ensure_service_allowed(service_name)
        client = await self._get_client()

        query: dict[str, str] = {"$format": "json"}
        if self.config.client:
            query["sap-client"] = self.config.client
        if params:
            query.update(params)

        clean_path = path.lstrip("/")
        url = f"{ODATA_BASE_PATH}/{service_name}/{clean_path}" if clean_path else f"{ODATA_BASE_PATH}/{service_name}/"

        headers: dict[str, str] = {}
        if self.config.auth_mode == "oauth2":
            token = await self._get_oauth_token(client)
            headers["Authorization"] = f"Bearer {token}"

        try:
            response = await client.get(url, params=query, headers=headers)
            if response.status_code == 401 and self.config.auth_mode == "oauth2":
                token = await self._get_oauth_token(client, force_refresh=True)
                headers["Authorization"] = f"Bearer {token}"
                response = await client.get(url, params=query, headers=headers)
        except httpx.TimeoutException as exc:
            raise SAPClientError(
                f"Request to SAP Gateway timed out after {self.config.timeout_seconds}s.",
                hint="Check VPN/firewall/DNS connectivity and SMICM HTTPS listener status.",
            ) from exc
        except httpx.ConnectError as exc:
            raise SAPClientError(
                "Unable to connect to SAP Gateway.",
                hint="Check SAP_URL, VPN/firewall rules, DNS, and TLS certificates (STRUST / SAP_CA_BUNDLE).",
            ) from exc
        except httpx.HTTPError as exc:
            raise SAPClientError(
                f"HTTP error communicating with SAP Gateway: {type(exc).__name__}",
                hint="Check TLS configuration and network connectivity.",
            ) from exc

        if response.status_code >= 400:
            raise SAPClientError(
                _extract_sap_error_message(response),
                status_code=response.status_code,
                hint=_http_error_hint(response.status_code),
            )

        if len(response.content) > self.config.max_response_bytes:
            raise SAPClientError(
                f"SAP response exceeded size limit ({self.config.max_response_bytes} bytes).",
                hint="Reduce 'top' or supply a more selective filter.",
            )

        try:
            return response.json()
        except ValueError as exc:
            raise SAPClientError(
                "SAP Gateway returned a non-JSON response.",
                status_code=response.status_code,
                hint="Confirm the endpoint is an OData V2 service and not an HTML login redirect.",
            ) from exc

    @staticmethod
    def _unwrap_results(payload: Any) -> list[dict[str, Any]]:
        if not isinstance(payload, dict):
            return []
        d = payload.get("d")
        if isinstance(d, dict) and isinstance(d.get("results"), list):
            return [row for row in d["results"] if isinstance(row, dict)]
        if isinstance(payload.get("value"), list):
            return [row for row in payload["value"] if isinstance(row, dict)]
        return []

    @staticmethod
    def _unwrap_entity(payload: Any) -> dict[str, Any]:
        if isinstance(payload, dict):
            d = payload.get("d")
            if isinstance(d, dict):
                return d
            return payload
        return {}

    @staticmethod
    def _strip_metadata(record: dict[str, Any]) -> dict[str, Any]:
        """Remove verbose OData ``__metadata`` and deferred navigation stubs for cleaner LLM context."""
        cleaned: dict[str, Any] = {}
        for key, value in record.items():
            if key == "__metadata":
                continue
            if isinstance(value, dict) and set(value.keys()) == {"__deferred"}:
                continue
            cleaned[key] = value
        return cleaned

    async def probe_connectivity(self) -> dict[str, Any]:
        """Verify SAP connectivity and authentication against the first allowed service."""
        service_name = sorted(self.config.allowed_apis)[0]
        await self.get(service_name, "")
        return {"status": "ok", "service_probed": service_name}

    async def get_business_partners(
        self,
        *,
        top: int = 10,
        search: str = "",
        category: str = "",
    ) -> list[dict[str, Any]]:
        params: dict[str, str] = {
            "$top": str(self._clamp_top(top)),
            "$select": (
                "BusinessPartner,BusinessPartnerFullName,BusinessPartnerCategory,"
                "BusinessPartnerGrouping,OrganizationBPName1,FirstName,LastName,Language"
            ),
        }
        filters: list[str] = []
        if search.strip():
            safe_search = escape_odata_string(search.strip())
            filters.append(f"substringof('{safe_search}',BusinessPartnerFullName)")
        if category.strip():
            safe_cat = escape_odata_string(category.strip())
            filters.append(f"BusinessPartnerCategory eq '{safe_cat}'")
        if filters:
            params["$filter"] = " and ".join(filters)

        payload = await self.get("API_BUSINESS_PARTNER", "A_BusinessPartner", params=params)
        return [self._strip_metadata(row) for row in self._unwrap_results(payload)]

    async def get_business_partner(self, business_partner_id: str) -> dict[str, Any]:
        bp_id = validate_sap_id(business_partner_id, "business_partner_id")
        encoded_key = quote(escape_odata_string(bp_id), safe="")
        params = {
            "$select": (
                "BusinessPartner,BusinessPartnerFullName,BusinessPartnerCategory,"
                "BusinessPartnerGrouping,OrganizationBPName1,FirstName,LastName,"
                "SearchTerm1,Language,CreationDate,LastChangeDate"
            )
        }
        payload = await self.get(
            "API_BUSINESS_PARTNER",
            f"A_BusinessPartner('{encoded_key}')",
            params=params,
        )
        return self._strip_metadata(self._unwrap_entity(payload))

    async def get_customer(self, customer_id: str) -> dict[str, Any]:
        cust_id = validate_sap_id(customer_id, "customer_id")
        encoded_key = quote(escape_odata_string(cust_id), safe="")
        params = {
            "$select": (
                "Customer,CustomerName,CustomerFullName,CustomerAccountGroup,"
                "NFPartnerIsNaturalPerson,CreationDate,DeletionIndicator"
            )
        }
        payload = await self.get(
            "API_BUSINESS_PARTNER",
            f"A_Customer('{encoded_key}')",
            params=params,
        )
        return self._strip_metadata(self._unwrap_entity(payload))

    async def get_sales_orders(
        self,
        *,
        top: int = 10,
        sold_to_party: str = "",
        overall_status: str = "",
    ) -> list[dict[str, Any]]:
        params: dict[str, str] = {
            "$top": str(self._clamp_top(top)),
            "$orderby": "CreationDate desc",
            "$select": (
                "SalesOrder,SalesOrderType,SalesOrganization,DistributionChannel,"
                "SoldToParty,PurchaseOrderByCustomer,SalesOrderDate,TotalNetAmount,"
                "TransactionCurrency,OverallSDProcessStatus,CreationDate"
            ),
        }
        filters: list[str] = []
        if sold_to_party.strip():
            safe_party = validate_sap_id(sold_to_party, "sold_to_party")
            filters.append(f"SoldToParty eq '{escape_odata_string(safe_party)}'")
        if overall_status.strip():
            safe_status = validate_sap_id(overall_status, "overall_status")
            filters.append(f"OverallSDProcessStatus eq '{escape_odata_string(safe_status)}'")
        if filters:
            params["$filter"] = " and ".join(filters)

        payload = await self.get("API_SALES_ORDER_SRV", "A_SalesOrder", params=params)
        return [self._strip_metadata(row) for row in self._unwrap_results(payload)]

    async def get_purchase_orders(
        self,
        *,
        top: int = 10,
        supplier: str = "",
    ) -> list[dict[str, Any]]:
        params: dict[str, str] = {
            "$top": str(self._clamp_top(top)),
            "$orderby": "PurchaseOrderDate desc",
            "$select": (
                "PurchaseOrder,CompanyCode,PurchaseOrderType,Supplier,"
                "PurchasingOrganization,PurchasingGroup,DocumentCurrency,"
                "PurchaseOrderDate,CreationDate,ReleaseIsNotCompleted"
            ),
        }
        if supplier.strip():
            safe_supplier = validate_sap_id(supplier, "supplier")
            params["$filter"] = f"Supplier eq '{escape_odata_string(safe_supplier)}'"

        payload = await self.get("API_PURCHASEORDER_PROCESS_SRV", "A_PurchaseOrder", params=params)
        return [self._strip_metadata(row) for row in self._unwrap_results(payload)]

    async def get_product(self, product_id: str) -> dict[str, Any]:
        prod_id = validate_sap_id(product_id, "product_id")
        encoded_key = quote(escape_odata_string(prod_id), safe="")
        params = {
            "$select": (
                "Product,ProductType,ProductGroup,BaseUnit,GrossWeight,"
                "NetWeight,WeightUnit,ProductHierarchy,IsMarkedForDeletion,"
                "CreationDate,LastChangeDate"
            )
        }
        payload = await self.get(
            "API_PRODUCT_SRV",
            f"A_Product('{encoded_key}')",
            params=params,
        )
        return self._strip_metadata(self._unwrap_entity(payload))
