"""Environment-driven configuration for the SAP S/4HANA MCP server."""

from __future__ import annotations

import os
from dataclasses import dataclass, field
from typing import Literal

AuthMode = Literal["basic", "oauth2", "cert"]
TransportMode = Literal["stdio", "streamable-http", "sse"]

DEFAULT_ALLOWED_APIS: frozenset[str] = frozenset(
    {
        "API_BUSINESS_PARTNER",
        "API_SALES_ORDER_SRV",
        "API_PURCHASEORDER_PROCESS_SRV",
        "API_PRODUCT_SRV",
    }
)


class ConfigError(ValueError):
    """Raised when required server configuration is missing or invalid."""


def _parse_bool(value: str | None, default: bool) -> bool:
    if value is None or value.strip() == "":
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes", "on"}:
        return True
    if normalized in {"0", "false", "no", "off"}:
        return False
    raise ConfigError(f"Invalid boolean value: {value!r}")


def _parse_int(name: str, value: str | None, default: int, *, minimum: int = 1) -> int:
    if value is None or value.strip() == "":
        return default
    try:
        parsed = int(value.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer, got {value!r}") from exc
    if parsed < minimum:
        raise ConfigError(f"{name} must be >= {minimum}, got {parsed}")
    return parsed


def _parse_float(name: str, value: str | None, default: float, *, minimum: float = 0.1) -> float:
    if value is None or value.strip() == "":
        return default
    try:
        parsed = float(value.strip())
    except ValueError as exc:
        raise ConfigError(f"{name} must be a number, got {value!r}") from exc
    if parsed < minimum:
        raise ConfigError(f"{name} must be >= {minimum}, got {parsed}")
    return parsed


@dataclass(frozen=True)
class SAPConfig:
    """Validated SAP S/4HANA connection and MCP runtime settings."""

    base_url: str
    client: str = ""
    auth_mode: AuthMode = "basic"

    # Basic auth (POC / permitted environments)
    username: str = ""
    password: str = ""

    # OAuth 2.0 Client Credentials (recommended for production)
    oauth_token_url: str = ""
    oauth_client_id: str = ""
    oauth_client_secret: str = ""
    oauth_scope: str = ""

    # Mutual TLS (certificate auth)
    client_cert: str = ""
    client_key: str = ""

    # TLS & network controls
    verify_tls: bool = True
    ca_bundle: str = ""
    timeout_seconds: float = 30.0
    max_results: int = 100
    max_response_bytes: int = 5 * 1024 * 1024

    # Security controls
    allowed_apis: frozenset[str] = field(default_factory=lambda: DEFAULT_ALLOWED_APIS)
    rate_limit_per_min: int = 60

    # MCP transport settings
    transport: TransportMode = "stdio"
    host: str = "127.0.0.1"
    port: int = 8000
    log_level: str = "INFO"

    def validate(self) -> None:
        """Validate configuration fields according to selected auth and transport modes."""
        if not self.base_url:
            raise ConfigError("SAP_URL is required (e.g. https://s4.example.com:44300)")
        if not (self.base_url.startswith("https://") or self.base_url.startswith("http://")):
            raise ConfigError("SAP_URL must start with https:// (or http:// for isolated local mock testing)")

        if self.auth_mode == "basic":
            if not self.username or not self.password:
                raise ConfigError("SAP_USER and SAP_PASSWORD are required when SAP_AUTH_MODE=basic")
        elif self.auth_mode == "oauth2":
            if not (self.oauth_token_url and self.oauth_client_id and self.oauth_client_secret):
                raise ConfigError(
                    "SAP_OAUTH_TOKEN_URL, SAP_OAUTH_CLIENT_ID, and SAP_OAUTH_CLIENT_SECRET "
                    "are required when SAP_AUTH_MODE=oauth2"
                )
        elif self.auth_mode == "cert":
            if not self.client_cert:
                raise ConfigError("SAP_CLIENT_CERT is required when SAP_AUTH_MODE=cert")
        else:
            raise ConfigError(f"Unsupported SAP_AUTH_MODE: {self.auth_mode!r} (use basic, oauth2, or cert)")

        if self.transport not in {"stdio", "streamable-http", "sse"}:
            raise ConfigError(
                f"Unsupported MCP_TRANSPORT: {self.transport!r} (use stdio, streamable-http, or sse)"
            )

        if not self.allowed_apis:
            raise ConfigError("SAP_ALLOWED_APIS must include at least one approved OData service")

        unknown = self.allowed_apis - DEFAULT_ALLOWED_APIS
        if unknown:
            raise ConfigError(
                f"Unsupported services in SAP_ALLOWED_APIS: {sorted(unknown)}. "
                f"Supported: {sorted(DEFAULT_ALLOWED_APIS)}"
            )

    @classmethod
    def from_env(cls, environ: dict[str, str] | None = None) -> SAPConfig:
        """Build and validate SAPConfig from environment variables."""
        env = os.environ if environ is None else environ

        raw_url = env.get("SAP_URL", "").strip().rstrip("/")
        auth_mode = env.get("SAP_AUTH_MODE", "basic").strip().lower()
        transport = env.get("MCP_TRANSPORT", "stdio").strip().lower()

        raw_allowed = env.get("SAP_ALLOWED_APIS", "").strip()
        if raw_allowed:
            allowed_apis = frozenset(item.strip() for item in raw_allowed.split(",") if item.strip())
        else:
            allowed_apis = DEFAULT_ALLOWED_APIS

        cfg = cls(
            base_url=raw_url,
            client=env.get("SAP_CLIENT", "").strip(),
            auth_mode=auth_mode,  # type: ignore[arg-type]
            username=env.get("SAP_USER", "").strip(),
            password=env.get("SAP_PASSWORD", ""),
            oauth_token_url=env.get("SAP_OAUTH_TOKEN_URL", "").strip(),
            oauth_client_id=env.get("SAP_OAUTH_CLIENT_ID", "").strip(),
            oauth_client_secret=env.get("SAP_OAUTH_CLIENT_SECRET", ""),
            oauth_scope=env.get("SAP_OAUTH_SCOPE", "").strip(),
            client_cert=env.get("SAP_CLIENT_CERT", "").strip(),
            client_key=env.get("SAP_CLIENT_KEY", "").strip(),
            verify_tls=_parse_bool(env.get("SAP_VERIFY_TLS"), default=True),
            ca_bundle=env.get("SAP_CA_BUNDLE", "").strip(),
            timeout_seconds=_parse_float("SAP_TIMEOUT_SECONDS", env.get("SAP_TIMEOUT_SECONDS"), 30.0),
            max_results=_parse_int("SAP_MAX_RESULTS", env.get("SAP_MAX_RESULTS"), 100, minimum=1),
            max_response_bytes=_parse_int(
                "SAP_MAX_RESPONSE_BYTES",
                env.get("SAP_MAX_RESPONSE_BYTES"),
                5 * 1024 * 1024,
                minimum=1024,
            ),
            allowed_apis=allowed_apis,
            rate_limit_per_min=_parse_int("MCP_RATE_LIMIT_PER_MIN", env.get("MCP_RATE_LIMIT_PER_MIN"), 60, minimum=1),
            transport=transport,  # type: ignore[arg-type]
            host=env.get("MCP_HOST", "127.0.0.1").strip() or "127.0.0.1",
            port=_parse_int("MCP_PORT", env.get("MCP_PORT"), 8000, minimum=1),
            log_level=env.get("MCP_LOG_LEVEL", "INFO").strip().upper() or "INFO",
        )
        cfg.validate()
        return cfg

    def tls_verify_option(self) -> bool | str:
        """Return the value expected by httpx's ``verify`` parameter."""
        if not self.verify_tls:
            return False
        if self.ca_bundle:
            return self.ca_bundle
        return True

    def cert_option(self) -> str | tuple[str, str] | None:
        """Return the value expected by httpx's ``cert`` parameter."""
        if self.auth_mode != "cert":
            return None
        if self.client_key:
            return (self.client_cert, self.client_key)
        return self.client_cert

    def redacted_summary(self) -> dict[str, object]:
        """Return non-sensitive config details safe for health checks and logs."""
        return {
            "sap_url": self.base_url,
            "sap_client": self.client or "(default)",
            "auth_mode": self.auth_mode,
            "verify_tls": self.verify_tls,
            "ca_bundle_configured": bool(self.ca_bundle),
            "allowed_apis": sorted(self.allowed_apis),
            "timeout_seconds": self.timeout_seconds,
            "max_results": self.max_results,
            "rate_limit_per_min": self.rate_limit_per_min,
            "transport": self.transport,
        }
