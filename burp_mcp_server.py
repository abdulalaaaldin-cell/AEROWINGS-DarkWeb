"""
ReconForge - Burp Suite FastMCP Server
Exposes Burp Suite proxy history, sitemap, and JavaScript assets as Model Context Protocol (MCP) tools.

Usage:
  python burp_mcp_server.py
"""

import os
import requests

try:
    from mcp.server.mcpserver import MCPServer as FastMCP
except (ImportError, ModuleNotFoundError):
    try:
        from mcp.server.fastmcp import FastMCP
    except (ImportError, ModuleNotFoundError):
        FastMCP = None

# Initialize FastMCP Server
mcp = FastMCP("ReconForge-BurpBridge")

BURP_API_URL = os.environ.get("BURP_API_URL", "http://127.0.0.1:1337/v0.1")
BURP_API_KEY = os.environ.get("BURP_API_KEY", "")

def _get_headers():
    h = {}
    if BURP_API_KEY:
        h["Authorization"] = f"Bearer {BURP_API_KEY}"
    return h

@mcp.tool()
def test_burp_connection() -> str:
    """Test if Burp Suite REST API or extension is reachable on localhost."""
    try:
        r = requests.get(f"{BURP_API_URL}/version", headers=_get_headers(), timeout=3)
        if r.status_code == 200:
            return f"Connected to Burp Suite successfully: {r.text}"
        return f"Burp responded with HTTP {r.status_code}"
    except Exception as e:
        return f"Failed to connect to Burp Suite: {str(e)}"

@mcp.tool()
def list_burp_javascript_files(domain: str) -> list[dict]:
    """
    Retrieve all JavaScript files discovered in Burp Suite's sitemap for the specified domain.
    """
    try:
        r = requests.get(f"{BURP_API_URL}/sitemap", headers=_get_headers(), params={"domain": domain}, timeout=5)
        if r.status_code == 200:
            items = r.json()
            js_files = []
            for item in items:
                url = item.get("url", "")
                if url.endswith(".js") or "javascript" in item.get("mime_type", "").lower():
                    js_files.append({
                        "url": url,
                        "status": item.get("status_code"),
                        "size": item.get("content_length")
                    })
            return js_files
        return [{"error": f"Burp returned HTTP {r.status_code}"}]
    except Exception as e:
        return [{"error": str(e)}]

@mcp.tool()
def fetch_script_content_from_burp(script_url: str) -> str:
    """
    Fetch the cached HTTP response body for a specific script URL from Burp Suite's proxy cache.
    """
    try:
        r = requests.get(f"{BURP_API_URL}/proxy/history", headers=_get_headers(), params={"url": script_url}, timeout=5)
        if r.status_code == 200:
            data = r.json()
            body = data.get("response_body", "")
            return body[:100000] # Safe 100KB slice
        return f"Script not found in Burp proxy history (HTTP {r.status_code})"
    except Exception as e:
        return f"Error retrieving script: {str(e)}"

if __name__ == "__main__":
    mcp.run(transport="stdio")
