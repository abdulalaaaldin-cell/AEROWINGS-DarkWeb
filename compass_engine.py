"""
Attack Compass Engine - ReconForge
Intelligent triage, passive static analysis, and opt-in active probing engine.
"""

import os
import re
import math
import json
import time
import datetime
import hashlib
import sqlite3
import urllib.parse
import concurrent.futures
from pathlib import Path

# Safe HTTP client
import requests
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry
from bs4 import BeautifulSoup

ROOT = Path(__file__).resolve().parent
DB = ROOT / "data" / "reconforge.db"

# ---------------------------------------------------------------------------
# Session with sane timeouts and limits
# ---------------------------------------------------------------------------
TIMEOUT_FAST = (1.5, 3.0)

def get_safe_session(max_retries=1):
    session = requests.Session()
    retry_strategy = Retry(
        total=max_retries,
        backoff_factor=0.2,
        status_forcelist=[500, 502, 503, 504],
        raise_on_status=False,
    )
    adapter = HTTPAdapter(max_retries=retry_strategy, pool_connections=15, pool_maxsize=30)
    session.mount("http://", adapter)
    session.mount("https://", adapter)
    session.headers.update({
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) ReconForge-AttackCompass/1.0",
        "Accept": "*/*",
    })
    return session

def get_db():
    conn = sqlite3.connect(DB, timeout=15)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def calc_entropy(text: str) -> float:
    """Shannon entropy calculator for secret detection."""
    if not text:
        return 0.0
    freq = {}
    for c in text:
        freq[c] = freq.get(c, 0) + 1
    length = len(text)
    return -sum((count / length) * math.log2(count / length) for count in freq.values())

# ---------------------------------------------------------------------------
# Recon Freshness & Delta Detection
# ---------------------------------------------------------------------------
def check_recon_freshness(target_id: int, max_age_hours: int = 24) -> dict:
    with get_db() as c:
        counts = dict(c.execute("SELECT kind, COUNT(*) FROM assets WHERE target_id=? GROUP BY kind", (target_id,)).fetchall())
        latest_asset = c.execute("SELECT created_at FROM assets WHERE target_id=? ORDER BY id DESC LIMIT 1", (target_id,)).fetchone()
        
    subdomains = counts.get("subdomain", 0)
    live_hosts = counts.get("live_host", 0)
    urls = counts.get("url", 0)
    ports = counts.get("port", 0)
    total = sum(counts.values())

    latest_ts = latest_asset["created_at"] if latest_asset else None
    age_hours = 9999.0
    if latest_ts:
        try:
            dt = datetime.datetime.strptime(latest_ts, "%Y-%m-%d %H:%M:%S")
            age_hours = (datetime.datetime.now() - dt).total_seconds() / 3600.0
        except Exception:
            age_hours = 0.0

    missing_stages = []
    if subdomains == 0:
        missing_stages.append(1)  # Subdomain discovery
    if live_hosts == 0:
        missing_stages.append(2)  # Live host probing
    if urls == 0:
        missing_stages.append(3)  # URLs / Endpoints
    if ports == 0:
        missing_stages.append(4)  # Ports

    is_fresh = (total > 0) and (age_hours <= max_age_hours) and (len(missing_stages) == 0)

    return {
        "is_fresh": is_fresh,
        "total_assets": total,
        "subdomains": subdomains,
        "live_hosts": live_hosts,
        "urls": urls,
        "ports": ports,
        "latest_ts": latest_ts,
        "age_hours": round(age_hours, 1),
        "missing_stages": missing_stages,
    }

# ---------------------------------------------------------------------------
# Tier 1 Passive Engine
# ---------------------------------------------------------------------------

# Signature Regexes for Tier 1 Passive Analysis
DOM_SINK_PATTERNS = [
    (r"(\.innerHTML\s*=\s*[^;\n]{2,80})", "innerHTML assignment", "HIGH"),
    (r"(\.outerHTML\s*=\s*[^;\n]{2,80})", "outerHTML assignment", "HIGH"),
    (r"(document\.write\s*\([^)\n]{2,80}\))", "document.write sink", "HIGH"),
    (r"(dangerouslySetInnerHTML\s*=\s*\{\s*__html:\s*[^}\n]{2,80}\})", "dangerouslySetInnerHTML React sink", "HIGH"),
    (r"(eval\s*\([^)\n]{2,80}\))", "eval() execution sink", "HIGH"),
    (r"(new\s+Function\s*\([^)\n]{2,80}\))", "new Function() constructor sink", "MEDIUM"),
    (r"(setTimeout\s*\(\s*['\"`][^)'\"`]{2,80}['\"`]\s*,)", "setTimeout string evaluation sink", "MEDIUM"),
    (r"((?:location\.href|window\.location)\s*=\s*[^;\n]{2,80})", "Client-side location assignment", "MEDIUM"),
]

SSRF_PARAM_REGEX = re.compile(
    r"[?&](redirect_uri|redirect_url|return_to|dest|destination|target|url|p_url|next|forward|fetch|proxy|endpoint|domain|callback|webhook|feed|feed_url|api_url)=([^&#\s]*)",
    re.IGNORECASE
)

UPLOAD_ENDPOINT_REGEX = re.compile(
    r"['\"`](https?://[^'\"`\s]*(?:s3[.-][a-z0-9-]+\.amazonaws\.com|[a-z0-9.-]+\.blob\.core\.windows\.net|storage\.googleapis\.com)[^'\"`\s]*)['\"`]|"
    r"['\"`](/[a-zA-Z0-9_\-/]*(?:upload|file-upload|attachment|avatar|presigned|s3-upload)[a-zA-Z0-9_\-/]*)['\"`]",
    re.IGNORECASE
)

SECRET_PATTERNS = [
    ("AWS Access Key", r"(AKIA[0-9A-Z]{16})", "HIGH", "CRITICAL", "Revoke exposed AWS IAM access key and inspect CloudTrail."),
    ("Google API Key", r"(AIza[0-9A-Za-z\-_]{35})", "HIGH", "HIGH", "Restrict API key scope in Google Cloud Console."),
    ("GitHub Personal Token", r"(ghp_[0-9a-zA-Z]{36}|github_pat_[0-9a-zA-Z_]{82})", "HIGH", "CRITICAL", "Revoke GitHub token and audit repository permissions."),
    ("Slack Token", r"(xox[baprs]-[0-9a-zA-Z]{10,48})", "HIGH", "HIGH", "Revoke Slack token in Slack App Management."),
    ("Stripe Secret Key", r"(sk_live_[0-9a-zA-Z]{24})", "HIGH", "CRITICAL", "Roll the live Stripe API secret key immediately."),
    ("Database URL Leak", r"((?:postgres|postgresql|mysql|mongodb|redis)://[a-zA-Z0-9_]+:[^@\s]+@[a-zA-Z0-9.-]+(?::\d+)?[^\s'\"`]*)", "HIGH", "CRITICAL", "Remove hardcoded database connection credentials."),
    ("RSA / SSH Private Key", r"(-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)", "HIGH", "CRITICAL", "Replace compromised private cryptographic key pair."),
    ("Internal Staging Domain", r"([a-zA-Z0-9.-]+\.(?:internal|corp|staging|dev|local)\.[a-zA-Z0-9.-]+)", "MEDIUM", "LOW", "Ensure internal domains are not exposed publicly in client bundles."),
]

def analyze_javascript_content(js_text: str, source_url: str) -> list:
    leads = []
    
    # 1. DOM Sinks
    for pattern, desc, confidence in DOM_SINK_PATTERNS:
        matches = re.finditer(pattern, js_text)
        for m in list(matches)[:5]:  # limit to top 5 per pattern to avoid flood
            snippet = m.group(1).strip()
            leads.append({
                "vuln_class": "XSS",
                "confidence": confidence,
                "severity": "HIGH" if confidence == "HIGH" else "MEDIUM",
                "title": f"DOM XSS Sink: {desc}",
                "description": f"Client-side JavaScript code assigns potentially untrusted data into an active execution sink ({desc}).",
                "asset_url": source_url,
                "param_name": "",
                "evidence": json.dumps({"sink_type": desc, "code_snippet": snippet[:200]}),
                "remediation": "Sanitize inputs with DOMPurify or use safe DOM properties like textContent instead of innerHTML/eval.",
            })

    # 2. postMessage Origin Check Analysis
    postmsg_matches = re.finditer(r"(addEventListener\s*\(\s*['\"]message['\"]\s*,\s*function[^{]*\{([^}]+)\})", js_text)
    for m in list(postmsg_matches)[:3]:
        full_handler = m.group(1)
        body = m.group(2)
        if "origin" not in body and "event.origin" not in body:
            leads.append({
                "vuln_class": "XSS",
                "confidence": "HIGH",
                "severity": "HIGH",
                "title": "Insecure postMessage Listener (Missing Origin Validation)",
                "description": "A window message event listener was detected that does not verify the sender's origin (event.origin). Any embedded iframe or popup can send unauthorized messages.",
                "asset_url": source_url,
                "param_name": "",
                "evidence": json.dumps({"handler_snippet": full_handler[:300]}),
                "remediation": "Verify event.origin against a strict whitelist before processing messages: if (event.origin !== 'https://trusted.com') return;",
            })

    # 3. Presigned URLs & File Upload endpoints
    for m in list(UPLOAD_ENDPOINT_REGEX.finditer(js_text))[:4]:
        matched_str = m.group(1) or m.group(2)
        if matched_str:
            is_cloud = "amazonaws" in matched_str or "googleapis" in matched_str or "windows.net" in matched_str
            leads.append({
                "vuln_class": "UPLOAD",
                "confidence": "HIGH" if is_cloud else "MEDIUM",
                "severity": "MEDIUM",
                "title": "Presigned Cloud Storage or File Upload Handler",
                "description": f"Discovered an endpoint or presigned cloud bucket reference for file uploads ({'Cloud Object Storage' if is_cloud else 'Relative Upload Endpoint'}). Test for MIME validation bypass, SVG XSS, and object key overwrites.",
                "asset_url": source_url,
                "param_name": "",
                "evidence": json.dumps({"upload_target": matched_str[:250]}),
                "remediation": "Enforce server-side MIME type verification, strip SVG execution vectors, and validate authorization for the designated object key.",
            })

    # 4. Secret & Information Disclosures
    for label, pattern, conf, sev, rem in SECRET_PATTERNS:
        for m in list(re.finditer(pattern, js_text))[:3]:
            val = m.group(1)
            # Mask partially for evidence
            masked = val[:6] + "..." + val[-4:] if len(val) > 12 else val[:4] + "..."
            leads.append({
                "vuln_class": "SECRET_LEAK",
                "confidence": conf,
                "severity": sev,
                "title": f"Sensitive Information Disclosure: {label}",
                "description": f"Detected an exposed {label} in public client-side JavaScript or HTML.",
                "asset_url": source_url,
                "param_name": "",
                "evidence": json.dumps({"secret_type": label, "preview": masked, "full_match_length": len(val)}),
                "remediation": rem,
            })

    # High-entropy token detection near suspicious keys
    entropy_matches = re.finditer(r"(?:api[_-]?key|secret|auth[_-]?token|access[_-]?token)\s*[:=]\s*['\"`]([a-zA-Z0-9_\-]{20,80})['\"`]", js_text, re.IGNORECASE)
    for m in list(entropy_matches)[:3]:
        candidate = m.group(1)
        entropy = calc_entropy(candidate)
        if entropy > 4.2:  # High randomness threshold
            masked = candidate[:4] + "..." + candidate[-4:]
            leads.append({
                "vuln_class": "SECRET_LEAK",
                "confidence": "MEDIUM",
                "severity": "HIGH",
                "title": "High-Entropy Secret / API Key Candidate",
                "description": f"Detected a high-entropy string ({entropy:.2f} bits) assigned to an authentication/secret identifier.",
                "asset_url": source_url,
                "param_name": "",
                "evidence": json.dumps({"entropy": round(entropy, 2), "preview": masked}),
                "remediation": "Audit this credential to verify if it is an active secret that should be kept server-side.",
            })

    return leads

def analyze_url_patterns(urls: list) -> list:
    leads = []
    seen = set()

    for u in urls:
        parsed = urllib.parse.urlparse(u)
        qs = urllib.parse.parse_qs(parsed.query)

        # Check SSRF / Redirect params
        for param, vals in qs.items():
            param_lower = param.lower()
            if param_lower in ("redirect_uri", "redirect_url", "return_to", "dest", "destination", "target", "url", "p_url", "next", "forward", "fetch", "proxy", "endpoint", "callback", "webhook", "feed"):
                sig = f"SSRF:{parsed.netloc}:{param_lower}"
                if sig not in seen:
                    seen.add(sig)
                    val_sample = vals[0] if vals else ""
                    leads.append({
                        "vuln_class": "SSRF",
                        "confidence": "HIGH" if param_lower in ("url", "fetch", "proxy", "endpoint") else "MEDIUM",
                        "severity": "HIGH" if param_lower in ("url", "fetch", "proxy") else "MEDIUM",
                        "title": f"Potential SSRF / Open Redirect Parameter: '{param}'",
                        "description": f"The query parameter '{param}' accepts external URLs or redirect targets. Test for Server-Side Request Forgery or Open Redirection.",
                        "asset_url": u,
                        "param_name": param,
                        "evidence": json.dumps({"parameter": param, "sample_value": val_sample[:100], "full_url": u[:250]}),
                        "remediation": "Enforce strict server-side URL whitelisting; reject arbitrary schemes (file://, gopher://, dict://) and private IP ranges (127.0.0.1, 10.0.0.0/8, 169.254.169.254).",
                    })

            # Check potential SQLi / LFI candidates
            if param_lower in ("id", "user_id", "cat", "item", "page", "query", "file", "path", "doc", "view", "template"):
                sig = f"PARAM:{parsed.netloc}:{param_lower}"
                if sig not in seen:
                    seen.add(sig)
                    leads.append({
                        "vuln_class": "MISCONFIG" if param_lower not in ("file", "path") else "LFI",
                        "confidence": "LOW",
                        "severity": "MEDIUM",
                        "title": f"Sensitive Parameter Target: '{param}'",
                        "description": f"Parameter '{param}' controls dynamic data lookup or file inclusion. Prime candidate for fuzzing or manual verification.",
                        "asset_url": u,
                        "param_name": param,
                        "evidence": json.dumps({"parameter": param, "full_url": u[:250]}),
                        "remediation": "Apply parameterized queries and validate all path arguments against an allowed baseline.",
                    })

    return leads

def run_tier1_passive(run_id: int, target_id: int, domain: str, update_status_cb=None):
    """
    Executes Tier 1 Passive Analysis.
    Never sends attack payloads. Read-only static inspection of live hosts and client bundles.
    """
    session = get_safe_session()

    if update_status_cb:
        update_status_cb("Harvesting assets & live endpoints...", 15)

    with get_db() as c:
        live_hosts = [r["value"] for r in c.execute("SELECT value FROM assets WHERE target_id=? AND kind='live_host' LIMIT 50", (target_id,)).fetchall()]
        url_assets = [r["value"] for r in c.execute("SELECT value FROM assets WHERE target_id=? AND kind='url' LIMIT 300", (target_id,)).fetchall()]
        subdomains = [r["value"] for r in c.execute("SELECT value FROM assets WHERE target_id=? AND kind='subdomain' LIMIT 50", (target_id,)).fetchall()]

    # Always ensure root domain and www variant are probed first
    candidate_hosts = [
        f"https://{domain}",
        f"https://www.{domain}",
        f"http://{domain}",
    ]

    if live_hosts:
        for h in live_hosts[:20]:
            host_str = h if h.startswith("http") else f"https://{h}"
            if host_str not in candidate_hosts:
                candidate_hosts.append(host_str)

    # Deduplicate hosts
    candidate_hosts = list(dict.fromkeys(candidate_hosts))[:12]

    all_leads = []
    
    # Analyze existing URL parameter patterns first
    if update_status_cb:
        update_status_cb("Analyzing URL parameter patterns (SSRF/Redirect/Input vectors)...", 30)
    url_leads = analyze_url_patterns(url_assets)
    all_leads.extend(url_leads)

    # Harvest JS bundles and check HTML responses
    if update_status_cb:
        update_status_cb("Fetching public pages & cataloging JavaScript bundles...", 45)

    discovered_js_urls = set()
    for u in url_assets:
        if u.lower().endswith(".js") or ".js?" in u.lower():
            discovered_js_urls.add(u)

    analyzed_hashes = set()
    js_files_analyzed = 0

    # Crawl initial HTML of top live hosts to find script tags & headers
    for host_url in candidate_hosts[:8]:
        try:
            resp = session.get(host_url, timeout=TIMEOUT_FAST, allow_redirects=True)
            # Check CSRF Cookie policies in response
            for cookie in resp.cookies:
                samesite = getattr(cookie, "_rest", {}).get("SameSite", "") or getattr(cookie, "SameSite", "")
                if not samesite or samesite.lower() == "none":
                    all_leads.append({
                        "vuln_class": "CSRF",
                        "confidence": "HIGH" if not samesite else "MEDIUM",
                        "severity": "MEDIUM",
                        "title": f"Permissive Session Cookie SameSite Policy ({cookie.name})",
                        "description": f"Cookie '{cookie.name}' has SameSite={'None' if samesite else 'Unset'}. If this cookie manages authentication or session state, cross-origin requests could initiate CSRF attacks.",
                        "asset_url": host_url,
                        "param_name": cookie.name,
                        "evidence": json.dumps({"cookie": cookie.name, "samesite": samesite or "None/Unset", "secure": cookie.secure}),
                        "remediation": "Configure SameSite=Lax or SameSite=Strict for all sensitive authentication cookies, and enforce custom CSRF tokens.",
                    })

            # Check HTML forms for mutations without anti-CSRF tokens
            if "text/html" in resp.headers.get("Content-Type", ""):
                soup = BeautifulSoup(resp.text[:500_000], "html.parser")
                for form in soup.find_all("form")[:10]:
                    method = form.get("method", "get").upper()
                    if method in ("POST", "PUT", "DELETE"):
                        inputs = form.find_all("input")
                        has_csrf = any("csrf" in inp.get("name", "").lower() or "token" in inp.get("name", "").lower() for inp in inputs)
                        if not has_csrf:
                            action = form.get("action", "")
                            all_leads.append({
                                "vuln_class": "CSRF",
                                "confidence": "MEDIUM",
                                "severity": "MEDIUM",
                                "title": "State-Changing Form Missing Anti-CSRF Token",
                                "description": f"Found an HTML form submitting via {method} to '{action}' without an apparent CSRF protection token input.",
                                "asset_url": urllib.parse.urljoin(host_url, action),
                                "param_name": "",
                                "evidence": json.dumps({"action": action, "method": method, "input_count": len(inputs)}),
                                "remediation": "Include an unpredictable, cryptographically strong anti-CSRF token in all state-changing HTML forms.",
                            })

                # Find script tags
                for script in soup.find_all("script"):
                    src = script.get("src")
                    if src:
                        full_js_url = urllib.parse.urljoin(host_url, src)
                        parsed_js = urllib.parse.urlparse(full_js_url)
                        # Capture scripts from target domain or relative paths or asset CDNs
                        if domain in parsed_js.netloc or not parsed_js.netloc or "static" in parsed_js.netloc:
                            discovered_js_urls.add(full_js_url)
                    elif script.string and len(script.string.strip()) > 30:
                        # Inline script
                        h = hashlib.sha256(script.string.encode("utf-8")).hexdigest()
                        if h not in analyzed_hashes:
                            analyzed_hashes.add(h)
                            js_files_analyzed += 1
                            inline_leads = analyze_javascript_content(script.string, host_url + "#inline-script")
                            all_leads.extend(inline_leads)
        except Exception:
            continue

    if update_status_cb:
        update_status_cb(f"Analyzing {min(len(discovered_js_urls), 25)} JavaScript scripts via static AST/pattern heuristics...", 65)

    # Fetch and analyze external JS bundles concurrently (capped at 25 files to respect limits)
    js_url_list = list(discovered_js_urls)[:25]

    def fetch_and_scan(js_url):
        try:
            r = session.get(js_url, timeout=TIMEOUT_FAST, stream=True)
            content = r.raw.read(1_500_000, decode_content=True)  # Up to 1.5MB
            text = content.decode("utf-8", errors="replace")
            h = hashlib.sha256(text.encode("utf-8")).hexdigest()
            return h, text, js_url
        except Exception:
            return None, None, js_url

    with concurrent.futures.ThreadPoolExecutor(max_workers=8) as executor:
        futures = [executor.submit(fetch_and_scan, u) for u in js_url_list]
        for f in concurrent.futures.as_completed(futures):
            h, text, js_url = f.result()
            if h and h not in analyzed_hashes and text:
                analyzed_hashes.add(h)
                js_files_analyzed += 1
                script_leads = analyze_javascript_content(text, js_url)
                all_leads.extend(script_leads)

    if update_status_cb:
        update_status_cb("Synthesizing results and calculating confidence rankings...", 85)

    # Deduplicate leads based on (vuln_class, title, asset_url, param_name)
    unique_leads = {}
    for lead in all_leads:
        key = (lead["vuln_class"], lead["title"], lead["asset_url"], lead.get("param_name", ""))
        if key not in unique_leads:
            unique_leads[key] = lead

    final_leads = list(unique_leads.values())

    # Save leads to DB
    with get_db() as c:
        for l in final_leads:
            c.execute("""
                INSERT INTO compass_leads(run_id, target_id, tier, vuln_class, confidence, severity, title, description, asset_url, param_name, evidence, remediation, created_at)
                VALUES(?, ?, 'tier1_passive', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                run_id, target_id, l["vuln_class"], l["confidence"], l.get("severity", "MEDIUM"),
                l["title"], l["description"], l["asset_url"], l.get("param_name", ""),
                l.get("evidence", ""), l.get("remediation", ""), now()
            ))

        # Calculate summary counts per class
        class_counts = {}
        for l in final_leads:
            cls = l["vuln_class"]
            class_counts[cls] = class_counts.get(cls, 0) + 1

        summary = {
            "js_files_analyzed": js_files_analyzed,
            "total_leads": len(final_leads),
            "high_confidence_count": sum(1 for l in final_leads if l["confidence"] == "HIGH"),
            "classes": class_counts,
        }

        c.execute("""
            UPDATE compass_runs SET
                status='completed',
                current_stage='Tier 1 Passive Analysis completed',
                progress_pct=100,
                tier1_summary=?,
                finished_at=?
            WHERE id=?
        """, (json.dumps(summary), now(), run_id))

    return final_leads

# ---------------------------------------------------------------------------
# Tier 2 Active Engine (Opt-in Only)
# ---------------------------------------------------------------------------

SQLI_ERROR_SIGNATURES = [
    ("MySQL", re.compile(r"(SQL syntax.*MySQL|Warning.*mysql_.*|valid MySQL result|MySqlClient\.)", re.IGNORECASE)),
    ("PostgreSQL", re.compile(r"(PostgreSQL.*ERROR|Warning.*\Wpg_.*|valid PostgreSQL result|Npgsql\.)", re.IGNORECASE)),
    ("SQLite", re.compile(r"(SQLite/JDBCDriver|SQLite.Exception|System.Data.SQLite.SQLiteException|unrecognized token:|near \".*?\": syntax error)", re.IGNORECASE)),
    ("MSSQL", re.compile(r"(Driver.*SQL[\-\_\ ]*Server|OLE DB.*SQL Server|\bSQL Server[^&lt;&quot;]+Driver|Unclosed quotation mark before the character string)", re.IGNORECASE)),
    ("Oracle", re.compile(r"(\bORA-[0-9]{4,5}|Oracle error|Oracle.*Driver)", re.IGNORECASE)),
]

LFI_PROBES = [
    ("../../../../etc/passwd", re.compile(r"root:.*:0:0:")),
    ("....//....//....//etc/passwd", re.compile(r"root:.*:0:0:")),
    (r"..\..\..\..\windows\win.ini", re.compile(r"\[fonts\]|\[extensions\]", re.IGNORECASE)),
]

SENSITIVE_FILES = [
    ("/.env", re.compile(r"(DB_PASSWORD|SECRET_KEY|APP_ENV|API_KEY)", re.IGNORECASE)),
    ("/.git/HEAD", re.compile(r"ref: refs/")),
    ("/.git/config", re.compile(r"\[core\]|repositoryformatversion")),
    ("/docker-compose.yml", re.compile(r"(version:|services:)")),
    ("/.well-known/security.txt", re.compile(r"Contact:", re.IGNORECASE)),
    ("/robots.txt", None),
]

def run_tier2_active(run_id: int, target_id: int, domain: str, update_status_cb=None):
    """
    Executes Tier 2 Active Probing.
    Sends lightweight, strictly scoped baseline verification requests.
    Explicitly opt-in only.
    """
    session = get_safe_session()
    active_leads = []

    with get_db() as c:
        c.execute("UPDATE compass_runs SET tier2_status='running' WHERE id=?", (run_id,))
        live_hosts = [r["value"] for r in c.execute("SELECT value FROM assets WHERE target_id=? AND kind='live_host' LIMIT 5", (target_id,)).fetchall()]
        urls_with_params = [r["value"] for r in c.execute("SELECT value FROM assets WHERE target_id=? AND kind='url' AND value LIKE '%?%' LIMIT 10", (target_id,)).fetchall()]

    candidate_hosts = [
        f"https://{domain}",
        f"https://www.{domain}",
    ]
    for h in live_hosts:
        host_str = h if h.startswith("http") else f"https://{h}"
        if host_str not in candidate_hosts:
            candidate_hosts.append(host_str)

    candidate_hosts = list(dict.fromkeys(candidate_hosts))[:3]

    # 1. Active Check: Security Misconfiguration & Exposed Sensitive Files
    if update_status_cb:
        update_status_cb("Tier 2: Probing for exposed configuration files & sensitive endpoints...", 20)

    for base in candidate_hosts[:3]:
        # Check HTTP Security Headers
        try:
            head_resp = session.get(base, timeout=TIMEOUT_FAST)
            headers = head_resp.headers

            missing_headers = []
            if "Content-Security-Policy" not in headers:
                missing_headers.append("Content-Security-Policy")
            if "X-Frame-Options" not in headers:
                missing_headers.append("X-Frame-Options")
            if base.startswith("https") and "Strict-Transport-Security" not in headers:
                missing_headers.append("Strict-Transport-Security")
            if "X-Content-Type-Options" not in headers:
                missing_headers.append("X-Content-Type-Options")

            if missing_headers:
                active_leads.append({
                    "vuln_class": "MISCONFIG",
                    "confidence": "HIGH",
                    "severity": "LOW",
                    "title": f"Missing Defensive HTTP Security Headers ({len(missing_headers)} missing)",
                    "description": f"The host {base} is missing standard defensive headers: {', '.join(missing_headers)}.",
                    "asset_url": base,
                    "param_name": "",
                    "evidence": json.dumps({"missing_headers": missing_headers, "present_headers": list(headers.keys())[:10]}),
                    "remediation": "Configure strong HTTP security response headers including CSP, HSTS, and X-Frame-Options.",
                })
        except Exception:
            pass

        # Probe for sensitive file disclosure
        for path, regex in SENSITIVE_FILES:
            probe_url = urllib.parse.urljoin(base, path)
            try:
                r = session.get(probe_url, timeout=TIMEOUT_FAST)
                if r.status_code == 200:
                    text_snippet = r.text[:1000]
                    matched = False
                    if regex:
                        if regex.search(text_snippet):
                            matched = True
                    else:
                        # e.g. robots.txt
                        matched = len(text_snippet.strip()) > 0

                    if matched:
                        active_leads.append({
                            "vuln_class": "MISCONFIG" if path == "/robots.txt" else "SECRET_LEAK",
                            "confidence": "HIGH",
                            "severity": "HIGH" if path in ("/.env", "/.git/HEAD", "/.git/config", "/docker-compose.yml") else "LOW",
                            "title": f"Active Exposure: Sensitive Resource Reachable ({path})",
                            "description": f"Probed path '{path}' returned HTTP 200 with signature-matching content.",
                            "asset_url": probe_url,
                            "param_name": "",
                            "evidence": json.dumps({"status_code": r.status_code, "body_preview": text_snippet[:200]}),
                            "remediation": f"Block public access to '{path}' in web server / reverse proxy rules.",
                        })
            except Exception:
                continue

    # 2. Active Check: SQL Injection (Error-based Signatures Only - No extraction)
    if update_status_cb:
        update_status_cb("Tier 2: Testing identified URL parameters for error-based SQLi signatures...", 50)

    for target_url in urls_with_params[:10]:
        parsed = urllib.parse.urlparse(target_url)
        params = urllib.parse.parse_qs(parsed.query)

        for p_name in list(params.keys())[:3]:
            # Inject single benign syntax breaker
            test_query = params.copy()
            test_query[p_name] = [test_query[p_name][0] + "'"]
            crafted_query = urllib.parse.urlencode(test_query, doseq=True)
            probe_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, crafted_query, parsed.fragment))

            try:
                r = session.get(probe_url, timeout=TIMEOUT_FAST)
                for db_engine, sig_re in SQLI_ERROR_SIGNATURES:
                    m = sig_re.search(r.text)
                    if m:
                        active_leads.append({
                            "vuln_class": "SQLI",
                            "confidence": "HIGH",
                            "severity": "CRITICAL",
                            "title": f"Error-Based SQL Injection Signature ({db_engine})",
                            "description": f"A single-quote syntax probe against parameter '{p_name}' provoked a {db_engine} database error message. Candidate for parameterization.",
                            "asset_url": probe_url,
                            "param_name": p_name,
                            "evidence": json.dumps({"db_engine": db_engine, "matched_error": m.group(0)[:150]}),
                            "remediation": "Use prepared statements / parameterized SQL queries. Disable verbose database error reporting in production.",
                        })
                        break
            except Exception:
                continue

    # 3. Active Check: Path Traversal / LFI Probes
    if update_status_cb:
        update_status_cb("Tier 2: Probing parameters for directory traversal / file inclusion signatures...", 80)

    for target_url in urls_with_params[:8]:
        parsed = urllib.parse.urlparse(target_url)
        params = urllib.parse.parse_qs(parsed.query)

        for p_name in list(params.keys()):
            if p_name.lower() in ("file", "page", "path", "doc", "view", "template", "include", "read"):
                for payload, sig_re in LFI_PROBES:
                    test_query = params.copy()
                    test_query[p_name] = [payload]
                    crafted_query = urllib.parse.urlencode(test_query, doseq=True)
                    probe_url = urllib.parse.urlunparse((parsed.scheme, parsed.netloc, parsed.path, parsed.params, crafted_query, parsed.fragment))

                    try:
                        r = session.get(probe_url, timeout=TIMEOUT_FAST)
                        m = sig_re.search(r.text)
                        if m:
                            active_leads.append({
                                "vuln_class": "LFI",
                                "confidence": "HIGH",
                                "severity": "CRITICAL",
                                "title": f"Path Traversal Signature Matched on '{p_name}'",
                                "description": f"Supplying relative path sequence '{payload}' returned a file signature match.",
                                "asset_url": probe_url,
                                "param_name": p_name,
                                "evidence": json.dumps({"payload": payload, "matched_signature": m.group(0)}),
                                "remediation": "Validate input against an explicit whitelist of permitted files and avoid direct file-system operations on user input.",
                            })
                            break
                    except Exception:
                        continue

    # Save Tier 2 leads
    with get_db() as c:
        for l in active_leads:
            c.execute("""
                INSERT INTO compass_leads(run_id, target_id, tier, vuln_class, confidence, severity, title, description, asset_url, param_name, evidence, remediation, created_at)
                VALUES(?, ?, 'tier2_active', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                run_id, target_id, l["vuln_class"], l["confidence"], l.get("severity", "HIGH"),
                l["title"], l["description"], l["asset_url"], l.get("param_name", ""),
                l.get("evidence", ""), l.get("remediation", ""), now()
            ))

        tier2_summary = {
            "probes_sent": len(candidate_hosts) * len(SENSITIVE_FILES) + len(urls_with_params) * 2,
            "leads_found": len(active_leads),
        }

        c.execute("""
            UPDATE compass_runs SET
                tier2_status='completed',
                tier2_summary=?
            WHERE id=?
        """, (json.dumps(tier2_summary), run_id))

    return active_leads
