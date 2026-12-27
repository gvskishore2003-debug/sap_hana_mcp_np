# SAP S/4HANA MCP Server

A deployable, **read-only** Model Context Protocol (MCP) server for **SAP S/4HANA OData V2 APIs**, supporting both:

- **Local stdio** (Claude Desktop)
- **Containerized / remote HTTP** (`streamable-http` via Docker / Kubernetes / managed MCP gateway)

## Available Tools (Read-Only)

| Tool | SAP OData V2 Service / Entity | Purpose |
| --- | --- | --- |
| `health_check` | First allowed service | Verifies connectivity and returns redacted config |
| `get_business_partners` | `API_BUSINESS_PARTNER/A_BusinessPartner` | List/search business partners |
| `get_business_partner` | `API_BUSINESS_PARTNER/A_BusinessPartner` | Retrieve single business partner by ID |
| `get_customer` | `API_BUSINESS_PARTNER/A_Customer` | Retrieve customer master details by ID |
| `get_sales_orders` | `API_SALES_ORDER_SRV/A_SalesOrder` | List recent sales orders (optional filters) |
| `get_purchase_orders` | `API_PURCHASEORDER_PROCESS_SRV/A_PurchaseOrder` | List recent purchase orders (optional supplier) |
| `get_product` | `API_PRODUCT_SRV/A_Product` | Retrieve material/product details by ID |

## Built-in Security Controls

- **Allowlisted OData APIs only** (`SAP_ALLOWED_APIS`) — blocks arbitrary URLs/services.
- **No write operations** (`GET` only; no arbitrary SQL/transactions).
- **Safe OData key & filter handling** — identifier validation and single-quote escaping.
- **Multiple auth modes** — `oauth2` (client credentials with token caching/refresh), `cert` (mTLS), and `basic` (POC).
- **TLS verified by default** with internal CA bundle support (`SAP_CA_BUNDLE`).
- **Automatic `sap-client` forwarding** when `SAP_CLIENT` is set.
- **Sliding-window rate limiter** (`MCP_RATE_LIMIT_PER_MIN`).
- **Structured JSON audit logs** to `stderr` (never logs credentials or full SAP payloads).

## Quick Start (Local — Claude Desktop)

1. Create a virtual environment and install the package:

   ```powershell
   python -m venv .venv
   .\.venv\Scripts\python.exe -m pip install --upgrade pip
   .\.venv\Scripts\python.exe -m pip install -e .
   ```

2. Copy [claude_desktop_config.example.json](claude_desktop_config.example.json) into:
   - **Windows:** `%APPDATA%\Claude\claude_desktop_config.json`
   - **macOS:** `~/Library/Application Support/Claude/claude_desktop_config.json`

   Replace `SAP_URL`, `SAP_CLIENT`, `SAP_USER`, `SAP_PASSWORD`, and the Python path with your environment's values. Keep Windows backslashes escaped (`\\`).

3. Fully restart Claude Desktop and verify the `sap-s4hana` tools appear.

## Quick Start (Docker — Remote HTTP Deployment)

1. Copy `.env.example` to `.env` and configure your SAP endpoint and credentials (prefer `SAP_AUTH_MODE=oauth2` or `cert` for production).
2. Build and run:

   ```powershell
   docker compose up --build -d
   ```

3. Point your MCP client or API gateway to `http://127.0.0.1:8000/mcp` (put TLS termination and caller authentication in front of it before exposing beyond localhost).

## SAP Prerequisites Summary

- **On-Premise / Private Cloud:** Technical `System` user (`SU01`), least-privilege read role (`PFCG` with `S_SERVICE` + business objects), activated OData services (`/IWFND/MAINT_SERVICE`), active ICF nodes (`SICF`), verified HTTPS/trust (`SMICM` / `STRUST`).
- **Public Cloud:** Configure a Communication User, Communication System, and Communication Arrangement in Fiori apps, then set `SAP_URL` and auth mode (`oauth2`, `cert`, or `basic`).

## Running Tests

```powershell
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
.\.venv\Scripts\pytest.exe
```

## Troubleshooting

| Error | Likely Cause | SAP Check |
| --- | --- | --- |
| `401` | Invalid credentials / locked user | `SU01`, OAuth client config |
| `403` | Missing authorization | `SU53`, `STAUTHTRACE`, `PFCG` |
| `404` | Service inactive / wrong ID or client | `/IWFND/MAINT_SERVICE`, `SICF`, `SAP_CLIENT` |
| `500` | Gateway or backend error | `/IWFND/ERROR_LOG`, `/IWBEP/ERROR_LOG` |
| Timeout / SSL | VPN, firewall, DNS, or untrusted CA | `SMICM`, `STRUST`, `SAP_CA_BUNDLE` |
