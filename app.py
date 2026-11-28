from flask import Flask, render_template, request, redirect, url_for, flash, jsonify, Response
from pathlib import Path
import sqlite3, subprocess, shlex, shutil, time, datetime, os, re, threading, json, csv, io, urllib.parse
import compass_engine
try:
    import ai_engine
except ImportError:
    ai_engine = None
import darkweb_engine
from ports import PORT_POOL, pick_free_port

ROOT = Path(__file__).resolve().parent
DB = ROOT / "data" / "reconforge.db"
DATA = ROOT / "data"
WORDLISTS = DATA / "wordlists"
DATA.mkdir(exist_ok=True)
WORDLISTS.mkdir(exist_ok=True)

# ---------------------------------------------------------------------------
# Ensure all installed security tool binaries are on PATH
# ---------------------------------------------------------------------------
TOOL_DIRS = [
    r"U:\DEPI\go-bin",
    r"C:\Users\ziada\go\bin",
    str(ROOT / ".venv" / "Scripts"),
]
for d in TOOL_DIRS:
    if os.path.isdir(d) and d not in os.environ.get("PATH", ""):
        os.environ["PATH"] = d + os.pathsep + os.environ.get("PATH", "")

app = Flask(__name__)
app.secret_key = os.environ.get("RECONFORGE_SECRET", "reconforge-local-secret-key-2026")

from translations import t as tr_lookup, TRANSLATIONS

THEME_CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "theme_config.json")
LANG_CONFIG_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "data", "lang_config.json")

def get_system_theme():
    try:
        if os.path.isfile(THEME_CONFIG_FILE):
            with open(THEME_CONFIG_FILE, "r", encoding="utf-8") as f:
                d = json.load(f)
                t = d.get("theme", "default")
                if t in ("default", "telegram", "crimson", "cyberpunk"):
                    return t
    except Exception:
        pass
    return "default"

def set_system_theme(theme_name):
    if theme_name not in ("default", "telegram", "crimson", "cyberpunk"):
        theme_name = "default"
    try:
        os.makedirs(os.path.dirname(THEME_CONFIG_FILE), exist_ok=True)
        with open(THEME_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump({"theme": theme_name}, f)
    except Exception as e:
        print("Error saving theme:", e)
    return theme_name

def get_system_lang():
    try:
        if os.path.isfile(LANG_CONFIG_FILE):
            with open(LANG_CONFIG_FILE, "r", encoding="utf-8") as f:
                d = json.load(f)
                l = d.get("lang", "ar")
                if l in ("en", "ar"):
                    return l
    except Exception:
        pass
    return "ar"

def set_system_lang(lang_name):
    if lang_name not in ("en", "ar"):
        lang_name = "ar"
    try:
        os.makedirs(os.path.dirname(LANG_CONFIG_FILE), exist_ok=True)
        with open(LANG_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump({"lang": lang_name}, f)
    except Exception as e:
        print("Error saving lang:", e)
    return lang_name

@app.context_processor
def inject_ports():
    cookie_theme = request.cookies.get("reconforge_theme")
    active_theme = cookie_theme if cookie_theme in ("default", "telegram", "crimson", "cyberpunk") else get_system_theme()

    cookie_lang = request.cookies.get("reconforge_lang")
    active_lang = cookie_lang if cookie_lang in ("en", "ar") else get_system_lang()

    return {
        "recon_port": os.environ.get("RECON_PORT_FIXED") or os.environ.get("RECON_PORT") or PORT_POOL[0],
        "darkweb_port": os.environ.get("DARKWEB_PORT_FIXED") or PORT_POOL[1],
        "active_theme": active_theme,
        "active_lang": active_lang,
        "is_rtl": (active_lang == "ar"),
        "t": lambda k, **kw: tr_lookup(k, active_lang, **kw),
        "translations_json": json.dumps(TRANSLATIONS.get(active_lang, {}))
    }

@app.route("/api/set-theme", methods=["POST"])
@app.route("/darkweb/api/set-theme", methods=["POST"])
def api_set_theme():
    data = request.get_json(silent=True) or {}
    t = data.get("theme", "default")
    saved = set_system_theme(t)
    resp = jsonify({"success": True, "theme": saved})
    resp.set_cookie("reconforge_theme", saved, max_age=31536000, path="/", samesite="Lax")
    return resp

@app.route("/api/set-lang", methods=["POST"])
@app.route("/darkweb/api/set-lang", methods=["POST"])
def api_set_lang():
    data = request.get_json(silent=True) or {}
    l = data.get("lang", "ar")
    saved = set_system_lang(l)
    resp = jsonify({"success": True, "lang": saved})
    resp.set_cookie("reconforge_lang", saved, max_age=31536000, path="/", samesite="Lax")
    return resp

TELEGRAM_CONFIG_FILE = os.path.join(os.path.dirname(__file__), "data", "telegram_config.json")

def get_telegram_config():
    try:
        if os.path.isfile(TELEGRAM_CONFIG_FILE):
            with open(TELEGRAM_CONFIG_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
    except Exception:
        pass
    return {"bot_token": "", "chat_id": "", "alert_scans": True, "alert_leaks": True}

def save_telegram_config(cfg):
    try:
        os.makedirs(os.path.dirname(TELEGRAM_CONFIG_FILE), exist_ok=True)
        with open(TELEGRAM_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
    except Exception as e:
        print("Error saving telegram config:", e)

def send_telegram_alert(text):
    cfg = get_telegram_config()
    bot_token = cfg.get("bot_token", "").strip()
    chat_id = cfg.get("chat_id", "").strip()
    if not bot_token or not chat_id:
        return False, "Bot token or Chat ID not configured"
    try:
        import urllib.request
        import urllib.parse
        url = f"https://api.telegram.org/bot{bot_token}/sendMessage"
        payload = urllib.parse.urlencode({
            "chat_id": chat_id,
            "text": text,
            "parse_mode": "HTML"
        }).encode("utf-8")
        req = urllib.request.Request(url, data=payload, headers={"User-Agent": "ReconForge-Alert/1.0"})
        with urllib.request.urlopen(req, timeout=8) as r:
            res = json.loads(r.read().decode("utf-8"))
            if res.get("ok"):
                return True, "Message delivered"
            return False, res.get("description", "Telegram API error")
    except Exception as e:
        return False, str(e)

@app.route("/api/telegram-config", methods=["GET", "POST"])
def api_telegram_config():
    if request.method == "POST":
        data = request.get_json(silent=True) or {}
        save_telegram_config(data)
        return jsonify({"success": True, "config": data})
    return jsonify(get_telegram_config())

@app.route("/api/telegram-test", methods=["POST"])
def api_telegram_test():
    data = request.get_json(silent=True) or {}
    token = data.get("bot_token", "").strip()
    cid = data.get("chat_id", "").strip()
    if token and cid:
        save_telegram_config(data)
    text = (
        "🚨 <b>[ReconForge Security Operations]</b>\n"
        "✅ <i>Telegram Alert Integration Active!</i>\n\n"
        "Push notifications for automated reconnaissance pipelines and DarkWeb threat intelligence are now connected."
    )
    ok, msg = send_telegram_alert(text)
    return jsonify({"success": ok, "message": msg})

# ---------------------------------------------------------------------------
# Tool Registry (used internally by the background pipeline)
# ---------------------------------------------------------------------------
TOOLS = {
    "subfinder": {
        "label": "Subdomain Discovery (Passive)",
        "cmd": "subfinder",
        "args": lambda target: ["-d", target, "-silent", "-no-color"],
        "kind": "subdomains",
        "source": "Subdomain Discovery",
    },
    "assetfinder": {
        "label": "Subdomain Discovery (Permutations)",
        "cmd": "assetfinder",
        "args": lambda target: ["--subs-only", target],
        "kind": "subdomains",
        "source": "Subdomain Discovery",
    },
    "httpx": {
        "label": "Live Web Server & Protocol Prober",
        "cmd": "httpx",
        "args": lambda target_file: ["-l", target_file, "-silent", "-no-color", "-status-code", "-title", "-threads", "50", "-timeout", "4"],
        "kind": "live_hosts_file",
        "source": "Host & Protocol Probing",
    },
    "httpx_fast": {
        "label": "Fast Web Server Prober (50 Threads)",
        "cmd": "httpx",
        "args": lambda target_file: ["-l", target_file, "-silent", "-no-color", "-status-code", "-title", "-threads", "50", "-timeout", "3", "-retries", "1"],
        "kind": "live_hosts_file",
        "source": "Host & Protocol Probing",
    },
    "dnsx": {
        "label": "DNS Resolution & Record Resolver",
        "cmd": "dnsx",
        "args": lambda target_file: ["-l", target_file, "-silent", "-no-color", "-t", "100"],
        "kind": "live_hosts_file",
        "source": "DNS Resolution",
    },
    "dnsx_fast": {
        "label": "Fast DNS Resolver (100 Threads)",
        "cmd": "dnsx",
        "args": lambda target_file: ["-l", target_file, "-silent", "-no-color", "-t", "100"],
        "kind": "live_hosts_file",
        "source": "DNS Resolution",
    },
    "gau": {
        "label": "Public URL Archive Harvester",
        "cmd": "gau",
        "args": lambda target: [target, "--threads", "10"],
        "kind": "urls",
        "source": "Archive Harvester",
    },
    "waybackurls": {
        "label": "Historical Endpoint Harvester",
        "cmd": "waybackurls",
        "args": lambda target: [target],
        "kind": "urls",
        "source": "Historical Harvester",
    },
    "katana": {
        "label": "Deep Web Crawler",
        "cmd": "katana",
        "args": lambda target: ["-u", "https://" + target, "-silent", "-no-color", "-depth", "2", "-c", "25", "-ct", "60s"],
        "kind": "urls",
        "source": "Web Crawler",
    },
    "naabu": {
        "label": "Network Port & Service Scanner",
        "cmd": "naabu",
        "args": lambda target: ["-host", target, "-top-ports", "100", "-rate", "250", "-silent", "-no-color"],
        "kind": "ports",
        "source": "Port Scanner",
    },
    "ffuf": {
        "label": "Fast Web Fuzzer",
        "cmd": "ffuf",
        "args": lambda target, wl: ["-u", target.rstrip("/") + "/FUZZ", "-w", wl, "-t", "30", "-maxtime", "90", "-mc", "200,204,301,302,307,401,403"],
        "kind": "fuzz",
        "source": "Web Fuzzer",
    },
    "gobuster": {
        "label": "Directory & File Enumerator",
        "cmd": "gobuster",
        "args": lambda target, wl: ["dir", "-u", target, "-w", wl, "-t", "20", "--to", "5s", "-q", "--nc", "-b", "404,403", "--exclude-length", "0"],
        "kind": "fuzz",
        "source": "Directory Enumerator",
    },
    "dirsearch": {
        "label": "Web Path Discovery Engine",
        "cmd": "dirsearch",
        "args": lambda target, wl: ["-u", target, "-w", wl, "-t", "25", "--max-time", "60", "--no-color", "-e", "php,asp,aspx,json,html,js,txt,bak"],
        "kind": "fuzz",
        "source": "Path Scanner",
    },
    "wfuzz": {
        "label": "Modular Web Fuzzer",
        "cmd": "wfuzz",
        "args": lambda target, wl: ["-w", wl, "--hc", "404", "-t", "20", target.rstrip("/") + "/FUZZ"],
        "kind": "fuzz",
        "source": "Web Fuzzer",
    },
}

# Reconnaissance Pipelines: Fast Recon (~45s) vs Deep Recon (Comprehensive)
PIPELINES = {
    "fast": {
        "id": "fast",
        "name": "Fast Recon",
        "badge": "⚡ ~45 SECONDS",
        "description": "High-speed subdomain enumeration & active host verification in under 1 minute",
        "stages": [
            {
                "stage_id": 1,
                "name": "Subdomain Discovery",
                "description": "Rapid certificate transparency & passive OSINT (subfinder)",
                "tools": ["subfinder"],
                "parallel": False,
            },
            {
                "stage_id": 2,
                "name": "Live Host & DNS Probing",
                "description": "50-thread concurrent HTTP probe & DNS resolver (httpx + dnsx)",
                "tools": ["httpx_fast", "dnsx_fast"],
                "parallel": True,
            },
        ],
    },
    "deep": {
        "id": "deep",
        "name": "Deep Recon",
        "badge": "🛡️ FULL COVERAGE",
        "description": "Exhaustive surface mapping, endpoints, web crawler & port scanning (~3–5m)",
        "stages": [
            {
                "stage_id": 1,
                "name": "Subdomain Discovery",
                "description": "Comprehensive subdomains (subfinder + assetfinder)",
                "tools": ["subfinder", "assetfinder"],
                "parallel": True,
            },
            {
                "stage_id": 2,
                "name": "Live Host & DNS Probing",
                "description": "Live HTTP verification, status codes & DNS (httpx + dnsx)",
                "tools": ["httpx", "dnsx"],
                "parallel": True,
            },
            {
                "stage_id": 3,
                "name": "Endpoint & URL Discovery",
                "description": "Public archive scraping & web crawler (gau + waybackurls + katana)",
                "tools": ["gau", "waybackurls", "katana"],
                "parallel": True,
            },
            {
                "stage_id": 4,
                "name": "Port & Service Mapping",
                "description": "High-speed port & service discovery (naabu at 250 pkts/s)",
                "tools": ["naabu"],
                "parallel": True,
            },
        ],
    },
}

# In-memory scan job tracker: {target_id: {...}}
active_scans = {}
active_scans_lock = threading.Lock()

# In-memory fuzz runs tracker: {run_id: {...}}
active_fuzz = {}
active_fuzz_lock = threading.Lock()

# In-memory compass runs tracker: {run_id: {...}}
active_compass = {}
active_compass_lock = threading.Lock()

# ---------------------------------------------------------------------------
# Database Helpers
# ---------------------------------------------------------------------------
def db():
    conn = sqlite3.connect(DB, timeout=10)
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys=ON")
    return conn

get_db = db

def init_db():
    with db() as c:
        c.executescript("""
        CREATE TABLE IF NOT EXISTS projects(id INTEGER PRIMARY KEY, name TEXT NOT NULL, description TEXT DEFAULT '', created_at TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS targets(id INTEGER PRIMARY KEY, project_id INTEGER NOT NULL, domain TEXT NOT NULL, label TEXT DEFAULT '', created_at TEXT NOT NULL, UNIQUE(project_id,domain), FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS assets(id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL, value TEXT NOT NULL, kind TEXT NOT NULL, source TEXT NOT NULL, tested INTEGER DEFAULT 0, created_at TEXT NOT NULL, UNIQUE(target_id,value,kind), FOREIGN KEY(target_id) REFERENCES targets(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL, tool TEXT NOT NULL, status TEXT NOT NULL, command TEXT DEFAULT '', output TEXT DEFAULT '', error TEXT DEFAULT '', exit_code INTEGER, started_at TEXT NOT NULL, finished_at TEXT, FOREIGN KEY(target_id) REFERENCES targets(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS fuzz_runs(id INTEGER PRIMARY KEY, target_id INTEGER NOT NULL, url TEXT NOT NULL, tool TEXT NOT NULL, wordlist TEXT NOT NULL, status TEXT NOT NULL, command TEXT DEFAULT '', output TEXT DEFAULT '', error TEXT DEFAULT '', exit_code INTEGER, started_at TEXT NOT NULL, finished_at TEXT, FOREIGN KEY(target_id) REFERENCES targets(id) ON DELETE CASCADE);
        CREATE TABLE IF NOT EXISTS compass_runs(
            id INTEGER PRIMARY KEY,
            target_id INTEGER NOT NULL,
            project_id INTEGER NOT NULL,
            status TEXT NOT NULL,
            mode TEXT NOT NULL,
            force_fresh INTEGER DEFAULT 0,
            recon_reused INTEGER DEFAULT 0,
            recon_stages_run TEXT DEFAULT '[]',
            recon_stages_skipped TEXT DEFAULT '[]',
            tier1_summary TEXT DEFAULT '{}',
            tier2_status TEXT DEFAULT 'not_started',
            tier2_summary TEXT DEFAULT '{}',
            current_stage TEXT DEFAULT '',
            progress_pct INTEGER DEFAULT 0,
            error TEXT DEFAULT '',
            started_at TEXT NOT NULL,
            finished_at TEXT,
            FOREIGN KEY(target_id) REFERENCES targets(id) ON DELETE CASCADE,
            FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS compass_leads(
            id INTEGER PRIMARY KEY,
            run_id INTEGER NOT NULL,
            target_id INTEGER NOT NULL,
            tier TEXT NOT NULL,
            vuln_class TEXT NOT NULL,
            confidence TEXT NOT NULL,
            severity TEXT NOT NULL,
            title TEXT NOT NULL,
            description TEXT NOT NULL,
            asset_url TEXT NOT NULL,
            param_name TEXT DEFAULT '',
            evidence TEXT DEFAULT '',
            remediation TEXT DEFAULT '',
            created_at TEXT NOT NULL,
            FOREIGN KEY(run_id) REFERENCES compass_runs(id) ON DELETE CASCADE,
            FOREIGN KEY(target_id) REFERENCES targets(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS ai_settings(
            key TEXT PRIMARY KEY,
            value TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS ai_runs(
            id INTEGER PRIMARY KEY,
            target TEXT NOT NULL,
            source_type TEXT NOT NULL,
            summary TEXT,
            results_json TEXT,
            created_at TEXT NOT NULL
        );
        CREATE TABLE IF NOT EXISTS burp_ingests(
            id INTEGER PRIMARY KEY,
            domain TEXT NOT NULL,
            project_id INTEGER NOT NULL,
            request_count INTEGER DEFAULT 0,
            unique_endpoints INTEGER DEFAULT 0,
            synced_at TEXT NOT NULL,
            FOREIGN KEY(project_id) REFERENCES projects(id) ON DELETE CASCADE
        );
        CREATE TABLE IF NOT EXISTS ai_autotests(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            target TEXT NOT NULL,
            status TEXT DEFAULT 'running',
            phase TEXT DEFAULT 'starting',
            activity_log TEXT DEFAULT '[]',
            findings TEXT DEFAULT '[]',
            started_at TEXT,
            finished_at TEXT,
            error TEXT
        );

        """)
        try:
            c.execute("ALTER TABLE assets ADD COLUMN tested INTEGER DEFAULT 0")
        except sqlite3.OperationalError:
            pass
        c.execute("UPDATE fuzz_runs SET status='interrupted', finished_at=datetime('now','localtime') WHERE status='running'")

init_db()

def now():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def clean_domain(raw):
    raw = raw.strip().lower()
    raw = re.sub(r"^https?://", "", raw)
    raw = raw.split("/")[0].split(":")[0]
    if not raw or len(raw) > 253 or not re.fullmatch(r"[a-z0-9.-]+", raw) or "." not in raw or ".." in raw:
        return None
    return raw

def strip_ansi(text):
    if not text:
        return ""
    return re.sub(r"\x1b\[[0-9;]*[a-zA-Z]", "", text).strip()

def parse_assets(target_id, output, kind, friendly_source):
    if kind not in ("subdomains", "urls", "ports", "live_hosts_file"):
        return
    cleaned_lines = [strip_ansi(x) for x in output.splitlines() if x.strip()]
    with db() as c:
        for line in cleaned_lines:
            if not line:
                continue
            if kind == "urls":
                asset_kind = "url"
            elif kind == "ports":
                asset_kind = "port"
            elif kind == "live_hosts_file":
                asset_kind = "live_host"
            else:
                asset_kind = "subdomain"
            c.execute(
                "INSERT OR IGNORE INTO assets(target_id,value,kind,source,created_at) VALUES(?,?,?,?,?)",
                (target_id, line, asset_kind, friendly_source, now()),
            )

# ---------------------------------------------------------------------------
# Background Process Runner with Cancel Support
# ---------------------------------------------------------------------------
def run_process_cancellable(cmd, timeout=180, target_id=None):
    p = subprocess.Popen(cmd, cwd=str(ROOT), stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, errors="replace")
    if target_id is not None:
        with active_scans_lock:
            if target_id in active_scans:
                active_scans[target_id]["active_process"] = p

    try:
        out, err = p.communicate(timeout=timeout)
    except subprocess.TimeoutExpired:
        p.kill()
        out, err = p.communicate()
        err += "\n[ReconForge] Subprocess halted after maximum allotted timeout."
        return out, err, 124
    finally:
        if target_id is not None:
            with active_scans_lock:
                if target_id in active_scans and active_scans[target_id].get("active_process") == p:
                    active_scans[target_id]["active_process"] = None

    return out, err, p.returncode

def _execute_single_tool(target_id, domain, tool_key):
    with active_scans_lock:
        if target_id in active_scans and active_scans[target_id].get("cancelled"):
            return "cancelled"

    t = TOOLS[tool_key]
    cmdname = t["cmd"]
    friendly_label = t["label"]
    friendly_source = t["source"]

    if shutil.which(cmdname) is None:
        with db() as c:
            c.execute(
                "INSERT INTO scans(target_id,tool,status,command,error,exit_code,started_at,finished_at) VALUES(?,?,?,?,?,?,?,?)",
                (target_id, friendly_label, "skipped", cmdname, "Tool binary not found in system PATH.", 127, now(), now()),
            )
        return "skipped"

    temp_path = None
    if t["kind"] in ("live_hosts_file",):
        with db() as c:
            subdomains = c.execute("SELECT value FROM assets WHERE target_id=? AND kind='subdomain' ORDER BY id", (target_id,)).fetchall()
        if not subdomains:
            input_data = domain + "\n"
        else:
            input_data = "\n".join([row["value"] for row in subdomains]) + "\n"
        temp_path = DATA / f"target_{target_id}_{tool_key}_{int(time.time() * 1000)}.txt"
        temp_path.write_text(input_data, encoding="utf-8")
        args = [cmdname] + t["args"](str(temp_path))
    else:
        args = [cmdname] + t["args"](domain)

    started = now()
    with db() as c:
        cur = c.execute(
            "INSERT INTO scans(target_id,tool,status,command,started_at) VALUES(?,?,?,?,?)",
            (target_id, friendly_label, "running", shlex.join(args), started),
        )
        scan_id = cur.lastrowid

    try:
        out, err, code = run_process_cancellable(args, timeout=240, target_id=target_id)
    except Exception as exc:
        out, err, code = "", str(exc), 1
    finally:
        if temp_path and temp_path.is_file():
            try:
                temp_path.unlink()
            except OSError:
                pass

    with active_scans_lock:
        is_cancelled = target_id in active_scans and active_scans[target_id].get("cancelled")

    if is_cancelled:
        status = "cancelled"
    else:
        status = "completed" if code == 0 else ("timeout" if code == 124 else "failed")

    out_clean = strip_ansi(out[:2_000_000])
    err_clean = strip_ansi(err[:500_000])

    with db() as c:
        c.execute(
            "UPDATE scans SET status=?,output=?,error=?,exit_code=?,finished_at=? WHERE id=?",
            (status, out_clean, err_clean, code, now(), scan_id),
        )

    if code == 0 and not is_cancelled:
        parse_assets(target_id, out, t["kind"], friendly_source)

    return status

def _background_scan_worker(target_id, domain, mode="fast"):
    pipeline_def = PIPELINES.get(mode, PIPELINES["fast"])
    stages = pipeline_def["stages"]
    total_stages = len(stages)
    try:
        for stage_idx, stage in enumerate(stages):
            with active_scans_lock:
                if target_id not in active_scans or active_scans[target_id].get("cancelled"):
                    break
                active_scans[target_id]["current_stage"] = stage["stage_id"]
                active_scans[target_id]["current_phase"] = f"Stage {stage['stage_id']}/{total_stages}: {stage['name']}"
                active_scans[target_id]["progress_pct"] = int((stage_idx / total_stages) * 100) + 5
                active_scans[target_id]["stages"][stage["stage_id"]] = "running"

            tools = stage["tools"]

            if stage.get("parallel"):
                threads = []
                for tk in tools:
                    t = threading.Thread(target=_execute_single_tool, args=(target_id, domain, tk), daemon=True)
                    threads.append(t)
                    t.start()
                for t in threads:
                    t.join()
            else:
                for tk in tools:
                    _execute_single_tool(target_id, domain, tk)

            # Update count and stage status after phase
            with db() as c:
                asset_count = c.execute("SELECT COUNT(*) FROM assets WHERE target_id=?", (target_id,)).fetchone()[0]

            with active_scans_lock:
                if target_id in active_scans:
                    active_scans[target_id]["assets_count"] = asset_count
                    active_scans[target_id]["stages"][stage["stage_id"]] = "completed"
                    active_scans[target_id]["progress_pct"] = int(((stage_idx + 1) / total_stages) * 100)

    except Exception as exc:
        with active_scans_lock:
            if target_id in active_scans:
                active_scans[target_id]["error"] = str(exc)
    finally:
        with db() as c:
            final_count = c.execute("SELECT COUNT(*) FROM assets WHERE target_id=?", (target_id,)).fetchone()[0]
            t_row = c.execute("SELECT domain FROM targets WHERE id=?", (target_id,)).fetchone()
            t_domain = t_row["domain"] if t_row else f"Target #{target_id}"
        with active_scans_lock:
            if target_id in active_scans:
                is_cancelled = active_scans[target_id].get("cancelled")
                active_scans[target_id]["status"] = "cancelled" if is_cancelled else "completed"
                active_scans[target_id]["progress_pct"] = 100
                active_scans[target_id]["current_phase"] = f"{pipeline_def['name']} cancelled" if is_cancelled else f"{pipeline_def['name']} completed"
                active_scans[target_id]["assets_count"] = final_count
                active_scans[target_id]["finished_at"] = now()
                active_scans[target_id]["active_process"] = None

        if not is_cancelled:
            try:
                cfg = get_telegram_config()
                if cfg.get("alert_scans"):
                    send_telegram_alert(
                        f"🛡️ ReconForge Scan Completed!\nTarget: {t_domain}\nMode: {pipeline_def['name']}\nAssets Discovered: {final_count}\nFinished At: {now()}"
                    )
            except Exception as e:
                print("Telegram scan alert error:", e)

# ---------------------------------------------------------------------------
# Template Context Processor
# ---------------------------------------------------------------------------
@app.context_processor
def common():
    with db() as c:
        active_scan_count = sum(1 for s in active_scans.values() if s.get("status") == "running")
        with active_compass_lock:
            active_compass_count = sum(1 for cr in active_compass.values() if cr.get("status") == "running")
        return {
            "nav_projects": c.execute("SELECT * FROM projects ORDER BY id DESC LIMIT 8").fetchall(),
            "active_scans_count": active_scan_count + active_compass_count,
        }

# ---------------------------------------------------------------------------
# Dashboard
# ---------------------------------------------------------------------------
@app.route("/")
@app.route("/dashboard")
@app.route("/overview")
def dashboard():
    with db() as c:
        total_projects = c.execute("SELECT COUNT(*) FROM projects").fetchone()[0]
        total_targets = c.execute("SELECT COUNT(*) FROM targets").fetchone()[0]
        total_assets = c.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
        total_scans = c.execute("SELECT COUNT(*) FROM scans").fetchone()[0] + c.execute("SELECT COUNT(*) FROM fuzz_runs").fetchone()[0]

        # Asset Breakdown by Kind
        kinds = dict(c.execute("SELECT kind, COUNT(*) FROM assets GROUP BY kind").fetchall())
        asset_breakdown = {
            "subdomains": kinds.get("subdomain", 0),
            "live_hosts": kinds.get("live_host", 0),
            "urls": kinds.get("url", 0),
            "ports": kinds.get("port", 0),
        }

        stats = {
            "projects": total_projects,
            "targets": total_targets,
            "assets": total_assets,
            "scans": total_scans,
            "breakdown": asset_breakdown,
        }

        recent_scans = c.execute(
            "SELECT scans.*, targets.domain FROM scans JOIN targets ON targets.id=scans.target_id ORDER BY scans.id DESC LIMIT 6"
        ).fetchall()

        projects_list = c.execute(
            "SELECT p.*, COUNT(DISTINCT t.id) targets, COUNT(DISTINCT a.id) assets "
            "FROM projects p LEFT JOIN targets t ON t.project_id=p.id LEFT JOIN assets a ON a.target_id=t.id "
            "GROUP BY p.id ORDER BY p.id DESC LIMIT 5"
        ).fetchall()

        all_targets = c.execute(
            "SELECT t.id, t.domain, p.name project_name FROM targets t JOIN projects p ON p.id=t.project_id ORDER BY t.id DESC"
        ).fetchall()

    return render_template(
        "dashboard.html",
        stats=stats,
        recent=recent_scans,
        projects=projects_list,
        targets=all_targets,
    )

# ---------------------------------------------------------------------------
# Projects
# ---------------------------------------------------------------------------
@app.route("/projects", methods=["GET", "POST"])
def projects():
    if request.method == "POST":
        name = request.form.get("name", "").strip()
        desc = request.form.get("description", "").strip()
        if not name:
            flash("Project name is required.", "error")
        else:
            with db() as c:
                c.execute("INSERT INTO projects(name,description,created_at) VALUES(?,?,?)", (name, desc, now()))
            flash(f"Project '{name}' created successfully.", "success")
        return redirect(url_for("projects"))

    with db() as c:
        items = c.execute(
            "SELECT p.*, COUNT(DISTINCT t.id) targets, COUNT(DISTINCT a.id) assets "
            "FROM projects p LEFT JOIN targets t ON t.project_id=p.id LEFT JOIN assets a ON a.target_id=t.id "
            "GROUP BY p.id ORDER BY p.id DESC"
        ).fetchall()
    return render_template("projects.html", projects=items)

@app.route("/projects/<int:project_id>")
def project_detail(project_id):
    with db() as c:
        p = c.execute("SELECT * FROM projects WHERE id=?", (project_id,)).fetchone()
        if not p:
            flash("Project not found.", "error")
            return redirect(url_for("projects"))
        targets = c.execute(
            "SELECT t.*, COUNT(DISTINCT a.id) assets, COUNT(DISTINCT s.id) scans "
            "FROM targets t LEFT JOIN assets a ON a.target_id=t.id LEFT JOIN scans s ON s.target_id=t.id "
            "WHERE t.project_id=? GROUP BY t.id ORDER BY t.id DESC",
            (project_id,),
        ).fetchall()
    return render_template("project_detail.html", project=p, targets=targets)

@app.route("/projects/<int:project_id>/delete", methods=["POST"])
def delete_project(project_id):
    with db() as c:
        p = c.execute("SELECT name FROM projects WHERE id=?", (project_id,)).fetchone()
        if p:
            c.execute("DELETE FROM projects WHERE id=?", (project_id,))
            flash(f"Project '{p['name']}' and all its targets and assets were deleted.", "success")
    return redirect(url_for("projects"))

@app.route("/projects/<int:project_id>/targets", methods=["POST"])
def add_target(project_id):
    domain = clean_domain(request.form.get("domain", ""))
    label = request.form.get("label", "").strip()
    if not domain:
        flash("Enter a valid root domain, for example example.com.", "error")
    else:
        with db() as c:
            if not c.execute("SELECT id FROM projects WHERE id=?", (project_id,)).fetchone():
                return "Project not found", 404
            try:
                c.execute("INSERT INTO targets(project_id,domain,label,created_at) VALUES(?,?,?,?)", (project_id, domain, label, now()))
                flash(f"Target '{domain}' added to project.", "success")
            except sqlite3.IntegrityError:
                flash("That domain target already exists in this project.", "error")
    return redirect(url_for("project_detail", project_id=project_id))

# ---------------------------------------------------------------------------
# Targets & Canonical Recon Operations
# ---------------------------------------------------------------------------
@app.route("/targets/<int:target_id>")
def target_detail(target_id):
    return redirect(url_for("recon", target_id=target_id))

@app.route("/targets/<int:target_id>/delete", methods=["POST"])
def delete_target(target_id):
    with db() as c:
        t = c.execute("SELECT domain, project_id FROM targets WHERE id=?", (target_id,)).fetchone()
        if t:
            c.execute("DELETE FROM targets WHERE id=?", (target_id,))
            flash(f"Target '{t['domain']}' and its collected assets were removed.", "success")
            return redirect(url_for("project_detail", project_id=t["project_id"]))
    return redirect(url_for("projects"))

@app.route("/targets/<int:target_id>/clear-assets", methods=["POST"])
def clear_assets(target_id):
    with db() as c:
        c.execute("DELETE FROM assets WHERE target_id=?", (target_id,))
        flash("Asset inventory cleared for this target.", "success")
    return redirect(url_for("recon", target_id=target_id))

@app.route("/targets/<int:target_id>/scan", methods=["POST"])
def scan(target_id):
    authorized = request.form.get("authorized") == "yes"
    if not authorized:
        flash("Please acknowledge scope authorization before starting.", "error")
        return redirect(url_for("recon", target_id=target_id))

    mode = request.form.get("mode", "fast").strip().lower()
    if mode not in PIPELINES:
        mode = "fast"

    with db() as c:
        target = c.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone()
        if not target:
            return "Target not found", 404
        domain = target["domain"]
        initial_assets = c.execute("SELECT COUNT(*) FROM assets WHERE target_id=?", (target_id,)).fetchone()[0]

    with active_scans_lock:
        if target_id in active_scans and active_scans[target_id].get("status") == "running":
            flash("Reconnaissance is already actively running for this target.", "error")
            return redirect(url_for("recon", target_id=target_id))

        pipeline_def = PIPELINES[mode]
        initial_stages = {s["stage_id"]: "pending" for s in pipeline_def["stages"]}

        active_scans[target_id] = {
            "status": "running",
            "target_id": target_id,
            "domain": domain,
            "mode": mode,
            "current_phase": f"Starting {pipeline_def['name']}...",
            "current_stage": 1,
            "progress_pct": 5,
            "assets_count": initial_assets,
            "started_at": now(),
            "started_ts": time.time(),
            "finished_at": None,
            "cancelled": False,
            "active_process": None,
            "stages": initial_stages,
        }

    thread = threading.Thread(target=_background_scan_worker, args=(target_id, domain, mode), daemon=True)
    thread.start()

    flash(f"{pipeline_def['name']} started in the background.", "success")
    return redirect(url_for("recon", target_id=target_id))

@app.route("/targets/<int:target_id>/cancel", methods=["POST"])
def cancel_scan(target_id):
    with active_scans_lock:
        if target_id in active_scans and active_scans[target_id].get("status") == "running":
            active_scans[target_id]["cancelled"] = True
            active_scans[target_id]["status"] = "cancelled"
            active_scans[target_id]["current_phase"] = "Cancelling operations..."
            proc = active_scans[target_id].get("active_process")
            if proc:
                try:
                    proc.kill()
                except Exception:
                    pass
            flash("Reconnaissance scan cancelled.", "warn")
    return redirect(url_for("recon", target_id=target_id))

# ---------------------------------------------------------------------------
# Dedicated Reconnaissance Operations Center
# ---------------------------------------------------------------------------
@app.route("/recon")
def recon():
    target_id = request.args.get("target_id", type=int)
    with db() as c:
        all_targets = c.execute(
            "SELECT t.id, t.domain, p.name project_name, p.id project_id FROM targets t JOIN projects p ON p.id=t.project_id ORDER BY t.id DESC"
        ).fetchall()

        if not all_targets:
            projects = c.execute("SELECT * FROM projects ORDER BY id DESC").fetchall()
            return render_template("recon_empty.html", projects=projects)

        target = None
        if target_id:
            target = c.execute(
                "SELECT t.*, p.name project_name, p.id project_id FROM targets t JOIN projects p ON p.id=t.project_id WHERE t.id=?",
                (target_id,)
            ).fetchone()

        if not target:
            target = all_targets[0]
            target_id = target["id"]

        # Detailed Asset Stats
        stats = {
            "total": c.execute("SELECT COUNT(*) FROM assets WHERE target_id=?", (target_id,)).fetchone()[0],
            "subdomains": c.execute("SELECT COUNT(*) FROM assets WHERE target_id=? AND kind='subdomain'", (target_id,)).fetchone()[0],
            "live_hosts": c.execute("SELECT COUNT(*) FROM assets WHERE target_id=? AND kind='live_host'", (target_id,)).fetchone()[0],
            "urls": c.execute("SELECT COUNT(*) FROM assets WHERE target_id=? AND kind='url'", (target_id,)).fetchone()[0],
            "ports": c.execute("SELECT COUNT(*) FROM assets WHERE target_id=? AND kind='port'", (target_id,)).fetchone()[0],
            "tested": c.execute("SELECT COUNT(*) FROM assets WHERE target_id=? AND tested=1", (target_id,)).fetchone()[0],
            "untested": c.execute("SELECT COUNT(*) FROM assets WHERE target_id=? AND (tested=0 OR tested IS NULL)", (target_id,)).fetchone()[0],
        }

        # Fetch all assets for data grid
        all_assets = c.execute("SELECT id, value, kind, source, COALESCE(tested, 0) as tested FROM assets WHERE target_id=? ORDER BY id DESC", (target_id,)).fetchall()
        assets_json = json.dumps([{"id": a["id"], "value": a["value"], "kind": a["kind"], "source": a["source"], "tested": bool(a["tested"])} for a in all_assets])
        scans = c.execute("SELECT * FROM scans WHERE target_id=? ORDER BY id DESC LIMIT 25", (target_id,)).fetchall()
        fuzz = c.execute("SELECT * FROM fuzz_runs WHERE target_id=? ORDER BY id DESC LIMIT 8", (target_id,)).fetchall()

    with active_scans_lock:
        scan_info = active_scans.get(target_id)
        scan_active = scan_info is not None and scan_info.get("status") == "running"
        stages_state = scan_info.get("stages", {}) if scan_info else {}
        active_mode = scan_info.get("mode", "fast") if scan_info else "fast"

    return render_template(
        "target_detail.html",
        target=target,
        all_targets=all_targets,
        stats=stats,
        assets_json=assets_json,
        scans=scans,
        fuzz=fuzz,
        scan_active=scan_active,
        stages_state=stages_state,
        pipelines=PIPELINES,
        active_mode=active_mode,
    )

@app.route("/recon/scan", methods=["POST"])
def recon_scan():
    target_id = request.form.get("target_id", type=int)
    raw_domain = request.form.get("domain", "").strip()
    project_id = request.form.get("project_id", type=int)
    mode = request.form.get("mode", "fast")
    if mode not in PIPELINES:
        mode = "fast"

    authorized = request.form.get("authorized") == "yes"
    if not authorized:
        flash("Please acknowledge scope authorization before starting reconnaissance.", "error")
        return redirect(url_for("recon", target_id=target_id if target_id else None))

    with db() as c:
        if not target_id and raw_domain:
            domain = clean_domain(raw_domain)
            if not domain:
                flash("Enter a valid target domain (e.g. example.com).", "error")
                return redirect(url_for("recon"))
            t = c.execute("SELECT * FROM targets WHERE domain=?", (domain,)).fetchone()
            if t:
                target_id = t["id"]
            else:
                if not project_id or not c.execute("SELECT id FROM projects WHERE id=?", (project_id,)).fetchone():
                    cur = c.execute("INSERT INTO projects(name, description, created_at) VALUES(?,?,?)",
                                    (f"{domain.split('.')[0].capitalize()} Scope", "Auto-created for Recon", now()))
                    project_id = cur.lastrowid
                cur = c.execute("INSERT INTO targets(project_id, domain, label, created_at) VALUES(?,?,?,?)",
                                (project_id, domain, "Recon Target", now()))
                target_id = cur.lastrowid

        if not target_id:
            flash("Please select a target or enter a valid domain.", "error")
            return redirect(url_for("recon"))

        target = c.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone()
        domain = target["domain"]
        initial_assets = c.execute("SELECT COUNT(*) FROM assets WHERE target_id=?", (target_id,)).fetchone()[0]

    with active_scans_lock:
        if target_id in active_scans and active_scans[target_id].get("status") == "running":
            flash("Reconnaissance is already actively running for this target.", "error")
            return redirect(url_for("recon", target_id=target_id))

        pipeline_def = PIPELINES[mode]
        initial_stages = {s["stage_id"]: "pending" for s in pipeline_def["stages"]}

        active_scans[target_id] = {
            "status": "running",
            "target_id": target_id,
            "domain": domain,
            "mode": mode,
            "current_phase": f"Starting {pipeline_def['name']}...",
            "current_stage": 1,
            "progress_pct": 5,
            "assets_count": initial_assets,
            "started_at": now(),
            "started_ts": time.time(),
            "finished_at": None,
            "cancelled": False,
            "active_process": None,
            "stages": initial_stages,
        }

    thread = threading.Thread(target=_background_scan_worker, args=(target_id, domain, mode), daemon=True)
    thread.start()

    flash(f"{pipeline_def['name']} started in background for {domain}.", "success")
    return redirect(url_for("recon", target_id=target_id))

# ---------------------------------------------------------------------------
# Live API Endpoints
# ---------------------------------------------------------------------------
@app.route("/api/scan-status/<int:target_id>")
def scan_status(target_id):
    with active_scans_lock:
        scan_info = active_scans.get(target_id)
        if not scan_info:
            return jsonify({"active": False, "status": "idle"})

        elapsed = int(time.time() - scan_info.get("started_ts", time.time())) if scan_info.get("status") == "running" else None
        return jsonify({
            "active": scan_info.get("status") == "running",
            "status": scan_info.get("status"),
            "mode": scan_info.get("mode", "fast"),
            "current_phase": scan_info.get("current_phase"),
            "current_stage": scan_info.get("current_stage", 1),
            "progress_pct": scan_info.get("progress_pct", 0),
            "assets_count": scan_info.get("assets_count", 0),
            "stages": scan_info.get("stages", {}),
            "elapsed_seconds": elapsed,
            "started_at": scan_info.get("started_at"),
            "finished_at": scan_info.get("finished_at"),
        })

@app.route("/api/assets/<int:target_id>")
def get_assets_json(target_id):
    kind = request.args.get("kind", "all")
    search = request.args.get("search", "").strip().lower()
    page = max(1, request.args.get("page", 1, type=int))
    per_page = min(200, max(10, request.args.get("per_page", 100, type=int)))
    offset = (page - 1) * per_page

    query_parts = ["target_id = ?"]
    params = [target_id]

    if kind != "all":
        query_parts.append("kind = ?")
        params.append(kind)

    if search:
        query_parts.append("value LIKE ?")
        params.append(f"%{search}%")

    where_clause = " WHERE " + " AND ".join(query_parts)

    with db() as c:
        total = c.execute(f"SELECT COUNT(*) FROM assets {where_clause}", params).fetchone()[0]
        rows = c.execute(
            f"SELECT id, value, kind, source, COALESCE(tested, 0) as tested, created_at FROM assets {where_clause} ORDER BY id DESC LIMIT ? OFFSET ?",
            params + [per_page, offset],
        ).fetchall()

    return jsonify({
        "assets": [dict(r) for r in rows],
        "total": total,
        "page": page,
        "per_page": per_page,
        "total_pages": (total + per_page - 1) // per_page if total > 0 else 1,
    })

@app.route("/api/assets/<int:asset_id>/toggle-tested", methods=["POST"])
def toggle_asset_tested(asset_id):
    with db() as c:
        row = c.execute("SELECT id, COALESCE(tested, 0) as tested FROM assets WHERE id=?", (asset_id,)).fetchone()
        if not row:
            return jsonify({"error": "Asset not found"}), 404
        new_state = 0 if row["tested"] == 1 else 1
        c.execute("UPDATE assets SET tested=? WHERE id=?", (new_state, asset_id))
        return jsonify({"success": True, "tested": bool(new_state), "id": asset_id})

@app.route("/api/assets/bulk-tested", methods=["POST"])
def bulk_asset_tested():
    data = request.get_json(silent=True) or {}
    asset_ids = data.get("asset_ids", [])
    tested = 1 if data.get("tested", True) else 0
    if not isinstance(asset_ids, list) or not asset_ids:
        return jsonify({"error": "No asset_ids provided"}), 400
    with db() as c:
        chunk_size = 500
        for i in range(0, len(asset_ids), chunk_size):
            chunk = asset_ids[i:i + chunk_size]
            placeholders = ",".join("?" for _ in chunk)
            c.execute(f"UPDATE assets SET tested=? WHERE id IN ({placeholders})", [tested] + chunk)
    return jsonify({"success": True, "count": len(asset_ids), "tested": bool(tested)})

@app.route("/targets/<int:target_id>/export")
def export_assets(target_id):
    kind = request.args.get("kind", "all")
    fmt = request.args.get("format", "txt")
    with db() as c:
        target = c.execute("SELECT domain FROM targets WHERE id=?", (target_id,)).fetchone()
        if not target:
            return "Target not found", 404
        domain = target["domain"]

        if kind == "all":
            rows = c.execute("SELECT value, kind, source, created_at FROM assets WHERE target_id=? ORDER BY id", (target_id,)).fetchall()
        else:
            rows = c.execute("SELECT value, kind, source, created_at FROM assets WHERE target_id=? AND kind=? ORDER BY id", (target_id, kind)).fetchall()

    if fmt == "csv":
        output = io.StringIO()
        writer = csv.writer(output)
        writer.writerow(["Value", "Kind", "Source", "Discovered At"])
        for r in rows:
            writer.writerow([r["value"], r["kind"], r["source"], r["created_at"]])
        content = output.getvalue()
        mimetype = "text/csv"
        filename = f"{domain}_{kind}_assets.csv"
    else:
        content = "\n".join([r["value"] for r in rows]) + "\n"
        mimetype = "text/plain"
        filename = f"{domain}_{kind}_assets.txt"

    return Response(
        content,
        mimetype=mimetype,
        headers={"Content-Disposition": f"attachment;filename={filename}"},
    )

# ---------------------------------------------------------------------------
# Fuzzing Lab
# ---------------------------------------------------------------------------
def parse_fuzz_findings(output, base_url=""):
    findings = []
    seen = set()
    base_clean = (base_url or "").rstrip("/")
    lines = (output or "").splitlines()
    for line in lines:
        line_s = line.strip()
        if not line_s or line_s.startswith(":: Progress:") or line_s.startswith("::"):
            continue

        # 1. ffuf format: path [Status: 200, Size: 123, Words: 45, Lines: 6, Duration: 25ms]
        m_ffuf = re.search(r"^([^\s\[]+)\s+\[Status:\s*(\d+),\s*Size:\s*(\d+),\s*Words:\s*(\d+)", line_s)
        if m_ffuf:
            p, st, sz, wd = m_ffuf.group(1).strip(), int(m_ffuf.group(2)), m_ffuf.group(3), m_ffuf.group(4)
            if not p.startswith("/"):
                p = "/" + p
            u = base_clean + p if base_clean else p
            if (p, st) not in seen:
                seen.add((p, st))
                findings.append({"path": p, "status": st, "size": sz, "words": wd, "url": u})
            continue

        # 2. dirsearch format: [12:34:56] 200 - 123B - /path -> redirect
        m_dir = re.search(r"\[\d{2}:\d{2}:\d{2}\]\s*(\d{3})\s*-\s*([0-9A-Za-z.]+)\s*-\s*([^\s]+)", line_s)
        if m_dir:
            st, sz, p = int(m_dir.group(1)), m_dir.group(2), m_dir.group(3).strip()
            if not p.startswith("/"):
                p = "/" + p
            u = base_clean + p if base_clean else p
            if (p, st) not in seen:
                seen.add((p, st))
                findings.append({"path": p, "status": st, "size": sz, "words": "-", "url": u})
            continue

        # 3. gobuster format: /path (Status: 200) [Size: 123]
        m_gob = re.search(r"^(/\S+)\s+\(Status:\s*(\d+)\)(?:\s+\[Size:\s*([0-9A-Za-z]+)\])?", line_s)
        if m_gob:
            p, st, sz = m_gob.group(1).strip(), int(m_gob.group(2)), m_gob.group(3) or "-"
            u = base_clean + p if base_clean else p
            if (p, st) not in seen:
                seen.add((p, st))
                findings.append({"path": p, "status": st, "size": sz, "words": "-", "url": u})
            continue

        # 4. wfuzz format: 000000012: 200 12 L 34 W 567 Ch "login"
        m_wf = re.search(r'^\d+:\s+(\d{3})\s+(\d+)\s+L\s+(\d+)\s+W\s+(\d+)\s+Ch\s+"([^"]+)"', line_s)
        if m_wf:
            st, wd, sz, p = int(m_wf.group(1)), m_wf.group(3), m_wf.group(4), m_wf.group(5).strip()
            if not p.startswith("/"):
                p = "/" + p
            u = base_clean + p if base_clean else p
            if (p, st) not in seen:
                seen.add((p, st))
                findings.append({"path": p, "status": st, "size": sz, "words": wd, "url": u})
            continue

    return findings

@app.route("/fuzzing")
def fuzzing():
    requested_run_id = request.args.get("run_id", type=int)
    with db() as c:
        targets = c.execute(
            "SELECT t.*,p.name project_name FROM targets t JOIN projects p ON p.id=t.project_id ORDER BY t.id DESC"
        ).fetchall()

        # Query past runs summary for switcher and audit navigation
        raw_runs = c.execute(
            "SELECT f.id, f.target_id, f.url, f.tool, f.wordlist, f.status, f.exit_code, f.started_at, f.finished_at, "
            "t.domain, p.name project_name, length(coalesce(f.output,'')) as out_len "
            "FROM fuzz_runs f "
            "JOIN targets t ON t.id=f.target_id "
            "JOIN projects p ON p.id=t.project_id "
            "ORDER BY f.id DESC LIMIT 100"
        ).fetchall()

        runs_summary = [dict(r) for r in raw_runs]

        # Determine the single "current run" to display
        active_run_id = None
        if requested_run_id:
            active_run_id = requested_run_id
        else:
            # Check for currently running scan first
            for r in runs_summary:
                if r["status"] == "running":
                    active_run_id = r["id"]
                    break
            # Otherwise pick the latest run
            if not active_run_id and runs_summary:
                active_run_id = runs_summary[0]["id"]

        current_run = None
        if active_run_id:
            full_run = c.execute(
                "SELECT f.*, t.domain, p.name project_name FROM fuzz_runs f "
                "JOIN targets t ON t.id=f.target_id "
                "JOIN projects p ON p.id=t.project_id WHERE f.id=?",
                (active_run_id,),
            ).fetchone()
            if full_run:
                current_run = dict(full_run)
                raw_out = current_run.get("output", "") or ""
                raw_err = current_run.get("error", "") or ""
                f_list = parse_fuzz_findings(raw_out, current_run.get("url", ""))
                current_run["findings"] = f_list
                current_run["findings_count"] = len(f_list)
                # Clean progress spam for snappy page rendering
                clean_err_lines = [l.strip() for l in raw_err.replace("\r", "\n").splitlines() if l.strip() and not l.strip().startswith(":: Progress:")]
                current_run["error"] = "\n".join(clean_err_lines[:50])
                clean_out_lines = [l.strip() for l in raw_out.replace("\r", "\n").splitlines() if l.strip() and not l.strip().startswith(":: Progress:")]
                current_run["output"] = "\n".join(clean_out_lines[:150])

        # Fetch discovered subdomains and live hosts for fast targeting
        raw_assets = c.execute(
            "SELECT target_id, value, kind FROM assets WHERE kind IN ('live_host', 'subdomain') ORDER BY id DESC"
        ).fetchall()
        hosts_map = {}
        for r in raw_assets:
            tid = r["target_id"]
            if tid not in hosts_map:
                hosts_map[tid] = []
            val = r["value"].split(" ")[0].strip()
            if val and val not in [x["val"] for x in hosts_map[tid]]:
                hosts_map[tid].append({"val": val, "kind": r["kind"]})

    return render_template(
        "fuzzing.html",
        targets=targets,
        current_run=current_run,
        runs_summary=runs_summary,
        hosts_map_json=json.dumps(hosts_map),
    )

@app.route("/api/fuzz-status")
def api_fuzz_status():
    run_id = request.args.get("run_id", type=int)
    with db() as c:
        raw_runs = c.execute(
            "SELECT f.*,t.domain FROM fuzz_runs f JOIN targets t ON t.id=f.target_id ORDER BY f.id DESC LIMIT 20"
        ).fetchall()
        runs_data = []
        has_running = False
        current_run_data = None
        for r in raw_runs:
            rd = dict(r)
            if rd.get("status") == "running":
                has_running = True
            if run_id and rd.get("id") == run_id:
                f_list = parse_fuzz_findings(rd.get("output", "") or "", rd.get("url", ""))
                rd["findings"] = f_list
                rd["findings_count"] = len(f_list)
                clean_err_lines = [l.strip() for l in (rd.get("error") or "").replace("\r", "\n").splitlines() if l.strip() and not l.strip().startswith(":: Progress:")]
                rd["error"] = "\n".join(clean_err_lines[:50])
                clean_out_lines = [l.strip() for l in (rd.get("output") or "").replace("\r", "\n").splitlines() if l.strip() and not l.strip().startswith(":: Progress:")]
                rd["output"] = "\n".join(clean_out_lines[:150])
                current_run_data = rd
            runs_data.append({"id": rd.get("id"), "status": rd.get("status"), "domain": rd.get("domain")})
    return jsonify({"runs": runs_data, "has_running": has_running, "current_run": current_run_data})

@app.route("/fuzzing/run", methods=["POST"])
def fuzz_run():
    target_id = request.form.get("target_id", type=int)
    url = request.form.get("url", "").strip().rstrip("/")
    tool = request.form.get("tool", "ffuf")
    wordlist_choice = request.form.get("wordlist", "common")
    custom = request.form.get("custom_wordlist", "").strip()

    if request.form.get("authorized") != "yes":
        flash("Confirm authorization before fuzzing.", "error")
        return redirect(url_for("fuzzing"))
    if tool not in ("ffuf", "gobuster", "dirsearch", "wfuzz"):
        flash("Invalid fuzzing tool.", "error")
        return redirect(url_for("fuzzing"))
    if not re.match(r"^https?://[a-zA-Z0-9.-]+(?::\d{1,5})?(?:/[^ ]*)?$", url):
        flash("Enter a valid base URL, e.g. https://example.com.", "error")
        return redirect(url_for("fuzzing"))

    if wordlist_choice == "custom":
        wl = custom
    else:
        wordlist_presets = {
            "common": WORDLISTS / "common.txt",
            "big": WORDLISTS / "big.txt",
            "medium": WORDLISTS / "directory-list-2.3-medium.txt",
            "large": WORDLISTS / "directory-list-2.3-medium.txt",
            "api": WORDLISTS / "api-endpoints.txt",
            "params": WORDLISTS / "burp-parameter-names.txt",
        }
        if wordlist_choice in wordlist_presets and wordlist_presets[wordlist_choice].is_file():
            wl = str(wordlist_presets[wordlist_choice])
        else:
            candidates = [
                str(WORDLISTS / "common.txt"),
                str(WORDLISTS / "big.txt"),
                str(WORDLISTS / "directory-list-2.3-medium.txt"),
                r"C:\SecLists\Discovery\Web-Content\common.txt",
                r"C:\SecLists\Discovery\Web-Content\directory-list-2.3-medium.txt",
                "/usr/share/seclists/Discovery/Web-Content/common.txt",
                "/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt",
                "/usr/share/wordlists/dirb/common.txt",
                "/usr/share/wordlists/dirb/big.txt",
            ]
            wl = next((x for x in candidates if Path(x).is_file()), "")

    if not wl or not Path(wl).is_file():
        flash("Wordlist not found. Please provide a valid custom wordlist path.", "error")
        return redirect(url_for("fuzzing"))

    with db() as c:
        target = c.execute("SELECT * FROM targets WHERE id=?", (target_id,)).fetchone()
        if not target:
            return "Target not found", 404
        # Validate that the URL belongs to the target domain or any of its subdomains
        parsed_target = urllib.parse.urlparse(url)
        url_host = (parsed_target.hostname or "").lower()
        domain = target["domain"].lower()
        if not (url_host == domain or url_host.endswith("." + domain)):
            flash(f"The URL hostname '{url_host}' must belong to target domain '{domain}' or any of its subdomains.", "error")
            return redirect(url_for("fuzzing"))

        cmdname = TOOLS[tool]["cmd"]
        if shutil.which(cmdname) is None:
            c.execute(
                "INSERT INTO fuzz_runs(target_id,url,tool,wordlist,status,command,error,exit_code,started_at,finished_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
                (target_id, url, TOOLS[tool]["label"], wordlist_choice, "missing_tool", cmdname, "Tool binary not found on PATH.", 127, now(), now()),
            )
            flash("Fuzzing tool binary was not found in PATH.", "error")
            return redirect(url_for("fuzzing"))

        args = [cmdname] + TOOLS[tool]["args"](url, wl)
        cur = c.execute(
            "INSERT INTO fuzz_runs(target_id,url,tool,wordlist,status,command,started_at) VALUES(?,?,?,?,?,?,?)",
            (target_id, url, TOOLS[tool]["label"], wordlist_choice, "running", shlex.join(args), now()),
        )
        run_id = cur.lastrowid

    def _async_fuzz():
        try:
            out, err, code = run_process_cancellable(args, timeout=180)
        except Exception as exc:
            out, err, code = "", str(exc), 1
        with db() as c:
            status = "completed" if code == 0 else ("timeout" if code == 124 else "failed")
            # Clean progress spam line noise (e.g. ffuf progress) to keep DB clean and fast
            clean_lines = [l for l in out.splitlines() if not l.startswith(":: Progress:")]
            clean_out = "\n".join(clean_lines)
            c.execute(
                "UPDATE fuzz_runs SET status=?,output=?,error=?,exit_code=?,finished_at=? WHERE id=?",
                (status, strip_ansi(clean_out[:2_000_000]), strip_ansi(err[:500_000]), code, now(), run_id),
            )

    threading.Thread(target=_async_fuzz, daemon=True).start()
    flash(f"Fuzzing run started in the background with {TOOLS[tool]['label']}.", "success")
    return redirect(url_for("fuzzing", run_id=run_id))

# ---------------------------------------------------------------------------
# History
# ---------------------------------------------------------------------------
@app.route("/history")
def history():
    with db() as c:
        scans = c.execute(
            "SELECT s.*,t.domain,p.name project_name FROM scans s JOIN targets t ON t.id=s.target_id "
            "JOIN projects p ON p.id=t.project_id ORDER BY s.id DESC LIMIT 100"
        ).fetchall()
        raw_fuzz = c.execute(
            "SELECT f.*,t.domain,p.name project_name FROM fuzz_runs f JOIN targets t ON t.id=f.target_id "
            "JOIN projects p ON p.id=t.project_id ORDER BY f.id DESC LIMIT 150"
        ).fetchall()
        fuzz = []
        for r in raw_fuzz:
            rd = dict(r)
            f_list = parse_fuzz_findings(rd.get("output", "") or "", rd.get("url", ""))
            rd["findings_count"] = len(f_list)
            clean_err_lines = [l.strip() for l in (rd.get("error") or "").replace("\r", "\n").splitlines() if l.strip() and not l.strip().startswith(":: Progress:")]
            rd["error"] = "\n".join(clean_err_lines[:30])
            clean_out_lines = [l.strip() for l in (rd.get("output") or "").replace("\r", "\n").splitlines() if l.strip() and not l.strip().startswith(":: Progress:")]
            rd["output"] = "\n".join(clean_out_lines[:50])
            fuzz.append(rd)
    return render_template("history.html", scans=scans, fuzz=fuzz)

@app.route("/history/scan/<int:scan_id>/delete", methods=["POST"])
def history_delete_scan(scan_id):
    with db() as c:
        c.execute("DELETE FROM scans WHERE id=?", (scan_id,))
    if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return jsonify({"success": True, "id": scan_id})
    flash("Recon scan record deleted from history.", "success")
    return redirect(url_for("history"))

@app.route("/history/fuzz/<int:fuzz_id>/delete", methods=["POST"])
def history_delete_fuzz(fuzz_id):
    with db() as c:
        c.execute("DELETE FROM fuzz_runs WHERE id=?", (fuzz_id,))
    if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return jsonify({"success": True, "id": fuzz_id})
    flash("Fuzzing run record deleted from history.", "success")
    return redirect(url_for("history"))

@app.route("/history/clear", methods=["POST"])
def history_clear_all():
    kind = request.form.get("kind") or (request.json.get("kind") if request.is_json else "all")
    with db() as c:
        if kind in ("scans", "all"):
            c.execute("DELETE FROM scans")
        if kind in ("fuzz", "all"):
            c.execute("DELETE FROM fuzz_runs")
    if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return jsonify({"success": True})
    flash("History archive cleared successfully.", "success")
    return redirect(url_for("history"))
    return render_template("history.html", scans=scans, fuzz=fuzz)

# ---------------------------------------------------------------------------
# Tools Registry
# ---------------------------------------------------------------------------
@app.route("/tools")
def tools_page():
    availability = {k: shutil.which(v["cmd"]) is not None for k, v in TOOLS.items()}
    paths = {k: shutil.which(v["cmd"]) or "Not in PATH" for k, v in TOOLS.items()}
    return render_template("tools.html", tools=TOOLS, availability=availability, paths=paths)

# ---------------------------------------------------------------------------
# Settings & Appearance (Themes)
# ---------------------------------------------------------------------------
@app.route("/settings")
@app.route("/darkweb/settings")
def settings_page():
    return render_template("settings.html")

# ---------------------------------------------------------------------------
# Platform Documentation & Guidelines
# ---------------------------------------------------------------------------
@app.route("/guidelines")
@app.route("/darkweb/guidelines")
def guidelines_page():
    return render_template("guidelines.html")

# ---------------------------------------------------------------------------
# Health endpoint
# ---------------------------------------------------------------------------
@app.route("/health")
def health():
    return {
        "app": "AeroWings",
        "database": DB.exists(),
        "python": os.sys.version.split()[0],
        "tools": {k: shutil.which(v["cmd"]) is not None for k, v in TOOLS.items()},
    }

# ---------------------------------------------------------------------------
# Attack Compass: Smart Orchestration & Vulnerability Lead Prioritization
# ---------------------------------------------------------------------------
def _background_compass_worker(run_id, target_id, project_id, domain, mode="fast", force_fresh=False):
    with active_compass_lock:
        active_compass[run_id] = {
            "status": "running",
            "current_stage": "Evaluating asset freshness...",
            "progress_pct": 5,
        }

    stages_run = []
    stages_skipped = []
    recon_reused = 0

    try:
        freshness = compass_engine.check_recon_freshness(target_id)
        if force_fresh or not freshness["is_fresh"]:
            pipeline_def = PIPELINES.get(mode, PIPELINES["fast"])
            all_stages = pipeline_def["stages"]

            if force_fresh:
                needed_stages = all_stages
            elif not freshness["is_fresh"] and freshness["total_assets"] == 0:
                needed_stages = all_stages
            else:
                needed_stages = [s for s in all_stages if s["stage_id"] in freshness["missing_stages"]]
                if not needed_stages:
                    needed_stages = all_stages

            for stage in all_stages:
                if stage in needed_stages:
                    stage_name = stage["name"]
                    stages_run.append(stage_name)
                    with active_compass_lock:
                        if run_id in active_compass:
                            active_compass[run_id]["current_stage"] = f"Recon: {stage_name}"
                            active_compass[run_id]["progress_pct"] = 15
                    with db() as c:
                        c.execute("UPDATE compass_runs SET current_stage=?, progress_pct=15 WHERE id=?", (f"Recon: {stage_name}", run_id))

                    tools = stage["tools"]
                    if stage.get("parallel"):
                        threads = []
                        for tk in tools:
                            t = threading.Thread(target=_execute_single_tool, args=(target_id, domain, tk), daemon=True)
                            threads.append(t)
                            t.start()
                        for t in threads:
                            t.join()
                    else:
                        for tk in tools:
                            _execute_single_tool(target_id, domain, tk)
                else:
                    stages_skipped.append(f"{stage['name']} (Fresh assets reused)")
        else:
            recon_reused = 1
            stages_skipped.append(f"All Recon Stages (Reused {freshness['total_assets']} fresh assets from {freshness['latest_ts']})")

        with db() as c:
            c.execute("""
                UPDATE compass_runs SET
                    recon_reused=?,
                    recon_stages_run=?,
                    recon_stages_skipped=?,
                    current_stage='Initiating Tier 1 Passive Analysis...',
                    progress_pct=30
                WHERE id=?
            """, (recon_reused, json.dumps(stages_run), json.dumps(stages_skipped), run_id))

        def _update_status(msg, pct):
            with active_compass_lock:
                if run_id in active_compass:
                    active_compass[run_id]["current_stage"] = msg
                    active_compass[run_id]["progress_pct"] = pct
            with db() as c:
                c.execute("UPDATE compass_runs SET current_stage=?, progress_pct=? WHERE id=?", (msg, pct, run_id))

        # Run Tier 1 Passive Analysis
        compass_engine.run_tier1_passive(run_id, target_id, domain, update_status_cb=_update_status)

    except Exception as exc:
        with active_compass_lock:
            if run_id in active_compass:
                active_compass[run_id]["status"] = "failed"
                active_compass[run_id]["current_stage"] = f"Error: {exc}"
        with db() as c:
            c.execute("UPDATE compass_runs SET status='failed', error=?, progress_pct=100, finished_at=? WHERE id=?", (str(exc), now(), run_id))
    finally:
        with active_compass_lock:
            if run_id in active_compass:
                active_compass[run_id]["status"] = "completed"
                active_compass[run_id]["progress_pct"] = 100

def _background_tier2_worker(run_id, target_id, domain):
    try:
        compass_engine.run_tier2_active(run_id, target_id, domain)
    except Exception as exc:
        with db() as c:
            c.execute("UPDATE compass_runs SET tier2_status='failed', error=? WHERE id=?", (str(exc), run_id))

@app.route("/compass")
def compass_index():
    with db() as c:
        projects = c.execute("SELECT * FROM projects ORDER BY id DESC").fetchall()
        targets = c.execute("SELECT t.*, p.name project_name FROM targets t JOIN projects p ON p.id=t.project_id ORDER BY t.id DESC").fetchall()
        runs = c.execute("""
            SELECT r.*, t.domain, p.name project_name,
                   (SELECT COUNT(*) FROM compass_leads WHERE run_id=r.id) lead_count
            FROM compass_runs r
            JOIN targets t ON t.id=r.target_id
            JOIN projects p ON p.id=r.project_id
            ORDER BY r.id DESC LIMIT 20
        """).fetchall()
    return render_template("compass.html", projects=projects, targets=targets, runs=runs, pipelines=PIPELINES)

@app.route("/compass/run", methods=["POST"])
def compass_run():
    if request.form.get("authorized") != "yes":
        flash("Scope authorization confirmation is required to run Attack Compass.", "error")
        return redirect(url_for("compass_index"))

    raw_domain = request.form.get("domain", "").strip()
    target_id_param = request.form.get("target_id", type=int)
    project_id_param = request.form.get("project_id", type=int)
    mode = request.form.get("mode", "fast")
    if mode not in PIPELINES:
        mode = "fast"
    force_fresh = request.form.get("force_fresh") == "yes"

    target_id = None
    project_id = None
    domain = None

    with db() as c:
        if target_id_param:
            t = c.execute("SELECT * FROM targets WHERE id=?", (target_id_param,)).fetchone()
            if t:
                target_id = t["id"]
                project_id = t["project_id"]
                domain = t["domain"]

        if not target_id and raw_domain:
            domain = clean_domain(raw_domain)
            if not domain:
                flash("Please enter a valid domain (e.g. example.com).", "error")
                return redirect(url_for("compass_index"))

            # Check if domain already exists
            t = c.execute("SELECT * FROM targets WHERE domain=?", (domain,)).fetchone()
            if t:
                target_id = t["id"]
                project_id = t["project_id"]
            else:
                # Auto-create project and target
                if project_id_param and c.execute("SELECT id FROM projects WHERE id=?", (project_id_param,)).fetchone():
                    project_id = project_id_param
                else:
                    proj_name = f"{domain.split('.')[0].capitalize()} Compass"
                    cur = c.execute("INSERT INTO projects(name, description, created_at) VALUES(?,?,?)",
                                    (proj_name, f"Auto-created by Attack Compass for {domain}", now()))
                    project_id = cur.lastrowid
                cur = c.execute("INSERT INTO targets(project_id, domain, label, created_at) VALUES(?,?,?,?)",
                                (project_id, domain, "Attack Compass Target", now()))
                target_id = cur.lastrowid

        if not target_id:
            flash("Please provide a target domain or select an existing target.", "error")
            return redirect(url_for("compass_index"))

        cur = c.execute("""
            INSERT INTO compass_runs(target_id, project_id, status, mode, force_fresh, current_stage, progress_pct, started_at)
            VALUES(?, ?, 'running', ?, ?, 'Initializing Attack Compass...', 5, ?)
        """, (target_id, project_id, mode, 1 if force_fresh else 0, now()))
        run_id = cur.lastrowid

    thread = threading.Thread(target=_background_compass_worker, args=(run_id, target_id, project_id, domain, mode, force_fresh), daemon=True)
    thread.start()

    flash("Attack Compass launched! Running smart reconnaissance and Tier 1 passive analysis.", "success")
    return redirect(url_for("compass_detail", run_id=run_id))

@app.route("/compass/<int:run_id>")
def compass_detail(run_id):
    with db() as c:
        run = c.execute("""
            SELECT r.*, t.domain, p.name project_name
            FROM compass_runs r
            JOIN targets t ON t.id=r.target_id
            JOIN projects p ON p.id=r.project_id
            WHERE r.id=?
        """, (run_id,)).fetchone()
        if not run:
            flash("Compass run not found.", "error")
            return redirect(url_for("compass_index"))

        leads = c.execute("SELECT * FROM compass_leads WHERE run_id=? ORDER BY id DESC", (run_id,)).fetchall()
        live_hosts = [r["value"] for r in c.execute("SELECT value FROM assets WHERE target_id=? AND kind='live_host' LIMIT 15", (run["target_id"],)).fetchall()]

    leads_list = [dict(l) for l in leads]

    # Priority rank: CRITICAL > HIGH > MEDIUM > LOW
    sev_weights = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1}
    conf_weights = {"HIGH": 3, "MEDIUM": 2, "LOW": 1}

    def sort_key(l):
        return (sev_weights.get(l.get("severity", "MEDIUM"), 1), conf_weights.get(l.get("confidence", "MEDIUM"), 1))

    start_here = sorted([l for l in leads_list if l["tier"] == "tier1_passive"], key=sort_key, reverse=True)[:10]

    tier1_summary = {}
    try:
        tier1_summary = json.loads(run["tier1_summary"]) if run["tier1_summary"] else {}
    except Exception:
        pass

    tier2_summary = {}
    try:
        tier2_summary = json.loads(run["tier2_summary"]) if run["tier2_summary"] else {}
    except Exception:
        pass

    stages_run = []
    try:
        stages_run = json.loads(run["recon_stages_run"]) if run["recon_stages_run"] else []
    except Exception:
        pass

    stages_skipped = []
    try:
        stages_skipped = json.loads(run["recon_stages_skipped"]) if run["recon_stages_skipped"] else []
    except Exception:
        pass

    return render_template(
        "compass_detail.html",
        run=run,
        leads=leads_list,
        start_here=start_here,
        tier1_summary=tier1_summary,
        tier2_summary=tier2_summary,
        stages_run=stages_run,
        stages_skipped=stages_skipped,
    )

@app.route("/compass/<int:run_id>/active-probe", methods=["POST"])
def compass_active_probe(run_id):
    if request.form.get("authorized_tier2") != "yes":
        flash("You must explicitly verify scope authorization before starting Tier 2 Active Probing.", "error")
        return redirect(url_for("compass_detail", run_id=run_id))

    with db() as c:
        run = c.execute("SELECT r.*, t.domain FROM compass_runs r JOIN targets t ON t.id=r.target_id WHERE r.id=?", (run_id,)).fetchone()
        if not run:
            flash("Run not found.", "error")
            return redirect(url_for("compass_index"))
        if run["tier2_status"] == "running":
            flash("Tier 2 Active Probing is already actively executing.", "error")
            return redirect(url_for("compass_detail", run_id=run_id))

        c.execute("UPDATE compass_runs SET tier2_status='running' WHERE id=?", (run_id,))

    thread = threading.Thread(target=_background_tier2_worker, args=(run_id, run["target_id"], run["domain"]), daemon=True)
    thread.start()

    flash("Tier 2 Active Probing launched in background.", "success")
    return redirect(url_for("compass_detail", run_id=run_id))

@app.route("/api/compass-status/<int:run_id>")
def compass_status_api(run_id):
    with db() as c:
        run = c.execute("SELECT * FROM compass_runs WHERE id=?", (run_id,)).fetchone()
        if not run:
            return jsonify({"error": "not_found"}), 404
        leads_count = c.execute("SELECT COUNT(*) FROM compass_leads WHERE run_id=?", (run_id,)).fetchone()[0]
        tier1_leads = c.execute("SELECT COUNT(*) FROM compass_leads WHERE run_id=? AND tier='tier1_passive'", (run_id,)).fetchone()[0]
        tier2_leads = c.execute("SELECT COUNT(*) FROM compass_leads WHERE run_id=? AND tier='tier2_active'", (run_id,)).fetchone()[0]

    return jsonify({
        "status": run["status"],
        "current_stage": run["current_stage"],
        "progress_pct": run["progress_pct"],
        "recon_reused": bool(run["recon_reused"]),
        "tier2_status": run["tier2_status"],
        "leads_count": leads_count,
        "tier1_leads": tier1_leads,
        "tier2_leads": tier2_leads,
        "started_at": run["started_at"],
        "finished_at": run["finished_at"],
        "error": run["error"],
    })

@app.route("/compass/<int:run_id>/export")
def compass_export(run_id):
    fmt = request.args.get("format", "json").lower()
    with db() as c:
        run = c.execute("SELECT r.*, t.domain, p.name project_name FROM compass_runs r JOIN targets t ON t.id=r.target_id JOIN projects p ON p.id=r.project_id WHERE r.id=?", (run_id,)).fetchone()
        if not run:
            return "Run not found", 404
        leads = [dict(l) for l in c.execute("SELECT * FROM compass_leads WHERE run_id=? ORDER BY id", (run_id,)).fetchall()]

    filename_base = f"attack_compass_{run['domain']}_{run_id}"

    if fmt == "csv":
        out = io.StringIO()
        writer = csv.writer(out)
        writer.writerow(["ID", "Tier", "Class", "Confidence", "Severity", "Title", "Asset URL", "Parameter", "Description", "Evidence", "Remediation"])
        for l in leads:
            writer.writerow([l["id"], l["tier"], l["vuln_class"], l["confidence"], l["severity"], l["title"], l["asset_url"], l.get("param_name", ""), l["description"], l.get("evidence", ""), l.get("remediation", "")])
        return Response(out.getvalue(), mimetype="text/csv", headers={"Content-Disposition": f"attachment;filename={filename_base}.csv"})

    elif fmt == "md":
        lines = [
            f"# Attack Compass Report: {run['domain']}",
            f"- **Project**: {run['project_name']}",
            f"- **Run ID**: #{run['id']}",
            f"- **Date**: {run['started_at']}",
            f"- **Recon Reused**: {'Yes' if run['recon_reused'] else 'No (Fresh Recon)'}",
            f"- **Total Leads**: {len(leads)}",
            "",
            "> **Disclaimer**: All findings represent prioritized leads for manual verification, not confirmed vulnerabilities.",
            "",
            "## Prioritized Leads",
            "",
        ]
        for l in leads:
            lines.append(f"### [{l['severity']} / {l['confidence']} Confidence] {l['title']}")
            lines.append(f"- **Class**: `{l['vuln_class']}` | **Tier**: `{l['tier']}`")
            lines.append(f"- **Asset**: `{l['asset_url']}`" + (f" | **Param**: `{l['param_name']}`" if l.get('param_name') else ""))
            lines.append(f"- **Description**: {l['description']}")
            if l.get("evidence"):
                lines.append(f"- **Evidence**: ```json\n{l['evidence']}\n```")
            if l.get("remediation"):
                lines.append(f"- **Remediation**: {l['remediation']}")
            lines.append("\n---\n")

        return Response("\n".join(lines), mimetype="text/markdown", headers={"Content-Disposition": f"attachment;filename={filename_base}.md"})

    elif fmt == "txt":
        lines = [
            f"=== ATTACK COMPASS REPORT: {run['domain']} ===",
            f"Run ID: #{run['id']} | Date: {run['started_at']}",
            f"Total Leads: {len(leads)}",
            "=" * 50,
            ""
        ]
        for l in leads:
            lines.append(f"[{l['severity']}][{l['confidence']} CONFIDENCE] {l['title']}")
            lines.append(f"  Class: {l['vuln_class']} | Asset: {l['asset_url']}")
            if l.get("param_name"):
                lines.append(f"  Parameter: {l['param_name']}")
            lines.append(f"  Description: {l['description']}")
            lines.append("-" * 40)
        return Response("\n".join(lines), mimetype="text/plain", headers={"Content-Disposition": f"attachment;filename={filename_base}.txt"})

    else:
        report = {
            "target": run["domain"],
            "project": run["project_name"],
            "run_id": run["id"],
            "mode": run["mode"],
            "recon_reused": bool(run["recon_reused"]),
            "started_at": run["started_at"],
            "finished_at": run["finished_at"],
            "leads_count": len(leads),
            "disclaimer": "Leads for manual verification, not confirmed vulnerabilities.",
            "leads": leads,
        }
        return Response(json.dumps(report, indent=2), mimetype="application/json", headers={"Content-Disposition": f"attachment;filename={filename_base}.json"})

@app.route("/compass/<int:run_id>/delete", methods=["POST"])
def compass_delete_run(run_id):
    with db() as c:
        c.execute("DELETE FROM compass_leads WHERE run_id=?", (run_id,))
        c.execute("DELETE FROM compass_runs WHERE id=?", (run_id,))
    if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return jsonify({"success": True, "id": run_id})
    flash("Attack Compass run deleted successfully.", "success")
    return redirect(url_for("compass"))

# ---------------------------------------------------------------------------
# AI Copilot & Burp Suite MCP Integration
# ---------------------------------------------------------------------------
def get_ai_setting(key, default=""):
    with db() as c:
        row = c.execute("SELECT value FROM ai_settings WHERE key=?", (key,)).fetchone()
        return row[0] if row else default

def set_ai_setting(key, value):
    with db() as c:
        c.execute("INSERT INTO ai_settings(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (key, value))

@app.route("/ai")
def ai_dashboard():
    with db() as c:
        projects = [dict(r) for r in c.execute("SELECT id, name FROM projects ORDER BY name").fetchall()]
        recent_runs = [dict(r) for r in c.execute("SELECT * FROM ai_runs ORDER BY id DESC").fetchall()]
        burp_ingests = [dict(r) for r in c.execute("""
            SELECT b.*, p.name as project_name, t.id as target_id 
            FROM burp_ingests b 
            JOIN projects p ON b.project_id=p.id 
            LEFT JOIN targets t ON t.project_id=b.project_id AND t.domain=b.domain
            ORDER BY b.id DESC LIMIT 25
        """).fetchall()]

    for r in recent_runs:
        try:
            r["data"] = json.loads(r["results_json"])
        except Exception:
            r["data"] = {}

    gemini_key = get_ai_setting("gemini_api_key", os.environ.get("GEMINI_API_KEY", ""))
    gemini_model = get_ai_setting("gemini_model", "gemini-3.1-flash-lite")
    burp_url = get_ai_setting("burp_api_url", "http://127.0.0.1:9876")
    burp_key = get_ai_setting("burp_api_key", "")
    offline_mode = get_ai_setting("offline_heuristic_mode", "0") == "1"

    return render_template("ai.html",
                           projects=projects,
                           recent_runs=recent_runs,
                           burp_ingests=burp_ingests,
                           gemini_key_masked=("••••••••" + gemini_key[-4:]) if len(gemini_key) > 8 else ("Configured" if gemini_key else ""),
                           has_gemini_key=bool(gemini_key),
                           gemini_model=gemini_model,
                           burp_url=burp_url,
                           burp_key=burp_key,
                           offline_mode=offline_mode)

@app.route("/ai/tab1/analyze-js", methods=["POST"])
def ai_tab1_analyze_js():
    data = request.json if (request.is_json and request.json) else request.form
    domain = data.get("domain", "").strip().lower()

    if not domain:
        return jsonify({"error": "Please enter a valid target domain."}), 400

    burp_url = get_ai_setting("burp_api_url", "http://127.0.0.1:9876")
    burp_key = get_ai_setting("burp_api_key", "")

    client = ai_engine.BurpClient(base_url=burp_url, api_key=burp_key)

    conn = client.test_connection()
    if conn.get("status") != "connected":
        return jsonify({"error": "Burp Suite is disconnected. Please start Burp Suite MCP Server on Port 9876."}), 503

    scripts = client.get_javascript_files_with_code(domain)
    if not scripts:
        return jsonify({
            "success": True,
            "domain": domain,
            "scripts_count": 0,
            "findings": {
                "endpoints": [],
                "dom_sinks": [],
                "secrets": [],
                "parameters": []
            },
            "summary": f"No JavaScript files captured in Burp for '{domain}'. Browse the application in Burp Suite proxy first."
        })

    all_endpoints = []
    all_dom_sinks = []
    all_secrets = []
    all_parameters = set()

    for s in scripts:
        code = s.get("code", "")
        if not code or len(code.strip()) < 10:
            continue
        res = ai_engine.extract_js_findings(code, source_file=s.get("url", s.get("filename", "script.js")))
        all_endpoints.extend(res.get("endpoints", []))
        all_dom_sinks.extend(res.get("dom_sinks", []))
        all_secrets.extend(res.get("secrets", []))
        for p in res.get("parameters", []):
            all_parameters.add(p)

    findings = {
        "endpoints": all_endpoints[:60],
        "dom_sinks": all_dom_sinks[:30],
        "secrets": all_secrets[:25],
        "parameters": sorted(list(all_parameters))[:40]
    }

    gemini_key = get_ai_setting("gemini_api_key", os.environ.get("GEMINI_API_KEY", ""))
    gemini_model = get_ai_setting("gemini_model", "gemini-3.1-flash-lite")
    offline_mode = get_ai_setting("offline_heuristic_mode", "0") == "1"

    summary = ai_engine.summarize_js_findings_with_ai(
        domain=domain,
        scripts_count=len(scripts),
        findings=findings,
        api_key="" if offline_mode else gemini_key,
        model_name=gemini_model
    )

    with db() as c:
        cur = c.execute("""
            INSERT INTO ai_runs(target, source_type, summary, results_json, created_at)
            VALUES(?, 'js_analysis', ?, ?, datetime('now', 'localtime'))
        """, (domain, summary, json.dumps({
            "domain": domain,
            "scripts_count": len(scripts),
            "findings": findings,
            "summary": summary
        })))
        run_id = cur.lastrowid

    return jsonify({
        "success": True,
        "run_id": run_id,
        "domain": domain,
        "scripts_count": len(scripts),
        "findings": findings,
        "summary": summary
    })

@app.route("/ai/tab2/ingest", methods=["POST"])
def ai_tab2_ingest():
    data = request.json if (request.is_json and request.json) else request.form
    domain = data.get("domain", "").strip().lower()
    project_id = data.get("project_id")

    if not domain:
        return jsonify({"error": "Please specify a domain to ingest."}), 400
    if not project_id:
        return jsonify({"error": "Please select a destination project."}), 400

    try:
        project_id = int(project_id)
    except ValueError:
        return jsonify({"error": "Invalid project ID."}), 400

    burp_url = get_ai_setting("burp_api_url", "http://127.0.0.1:9876")
    burp_key = get_ai_setting("burp_api_key", "")
    client = ai_engine.BurpClient(base_url=burp_url, api_key=burp_key)

    conn = client.test_connection()
    if conn.get("status") != "connected":
        return jsonify({"error": "Burp Suite is disconnected."}), 503

    traffic = client.fetch_burp_traffic_raw(count=500, domain=domain)
    matched = [t for t in traffic if domain in t.get("host", "").lower()]

    if not matched:
        return jsonify({"error": f"No traffic found in Burp proxy for domain '{domain}'."}), 404

    now_str = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    with db() as c:
        row = c.execute("SELECT id FROM targets WHERE project_id=? AND domain=?", (project_id, domain)).fetchone()
        if row:
            target_id = row[0]
        else:
            cur = c.execute("INSERT INTO targets(project_id, domain, label, created_at) VALUES(?, ?, 'Burp Ingest', ?)", (project_id, domain, now_str))
            target_id = cur.lastrowid

        unique_hosts = set()
        unique_urls = set()

        for item in matched:
            host = item.get("host", "").strip()
            url = item.get("url", "").strip()
            if host:
                unique_hosts.add(host)
            if url:
                unique_urls.add(url)

        for h in unique_hosts:
            c.execute("INSERT OR IGNORE INTO assets(target_id, value, kind, source, created_at) VALUES(?, ?, 'subdomains', 'Burp MCP Ingest', ?)", (target_id, h, now_str))
        for u in unique_urls:
            c.execute("INSERT OR IGNORE INTO assets(target_id, value, kind, source, created_at) VALUES(?, ?, 'urls', 'Burp MCP Ingest', ?)", (target_id, u, now_str))

        c.execute("""
            INSERT INTO burp_ingests(domain, project_id, request_count, unique_endpoints, synced_at)
            VALUES(?, ?, ?, ?, ?)
        """, (domain, project_id, len(matched), len(unique_urls), now_str))

        proj_row = c.execute("SELECT name FROM projects WHERE id=?", (project_id,)).fetchone()
        project_name = proj_row[0] if proj_row else f"Project #{project_id}"

    return jsonify({
        "success": True,
        "domain": domain,
        "project_id": project_id,
        "project_name": project_name,
        "target_id": target_id,
        "request_count": len(matched),
        "unique_hosts": len(unique_hosts),
        "unique_endpoints": len(unique_urls),
        "synced_at": now_str
    })

@app.route("/ai/tab3/compass-endpoints", methods=["POST"])
def ai_tab3_compass_endpoints():
    data = request.json if (request.is_json and request.json) else request.form
    domain = data.get("domain", "").strip().lower()

    if not domain:
        return jsonify({"error": "Please enter a target domain."}), 400

    burp_url = get_ai_setting("burp_api_url", "http://127.0.0.1:9876")
    burp_key = get_ai_setting("burp_api_key", "")
    gemini_key = get_ai_setting("gemini_api_key", os.environ.get("GEMINI_API_KEY", ""))
    gemini_model = get_ai_setting("gemini_model", "gemini-3.1-flash-lite")
    offline_mode = get_ai_setting("offline_heuristic_mode", "0") == "1"

    client = ai_engine.BurpClient(base_url=burp_url, api_key=burp_key)
    conn = client.test_connection()
    if conn.get("status") != "connected":
        return jsonify({"error": "Burp Suite is disconnected. Please connect Burp Suite MCP Server first."}), 503

    endpoints = client.get_domain_endpoints(domain)
    if not endpoints:
        return jsonify({
            "success": True,
            "domain": domain,
            "count": 0,
            "endpoints": [],
            "message": f"No endpoints captured in Burp for '{domain}'. Make requests through Burp proxy first."
        })

    if not offline_mode and gemini_key:
        ranked = ai_engine.rank_endpoints_with_ai(endpoints, domain, gemini_key, model_name=gemini_model)
    else:
        ranked = ai_engine.rank_endpoints_heuristically(endpoints)

    summary = f"Compass triage complete for '{domain}'. Analyzed {len(endpoints)} unique endpoint(s) from Burp proxy traffic."

    with db() as c:
        cur = c.execute("""
            INSERT INTO ai_runs(target, source_type, summary, results_json, created_at)
            VALUES(?, 'compass_explainer', ?, ?, datetime('now', 'localtime'))
        """, (domain, summary, json.dumps({
            "domain": domain,
            "count": len(ranked),
            "endpoints": ranked,
            "summary": summary
        })))
        run_id = cur.lastrowid

    return jsonify({
        "success": True,
        "run_id": run_id,
        "domain": domain,
        "count": len(ranked),
        "endpoints": ranked,
        "summary": summary
    })

@app.route("/ai/tab3/explain-endpoint", methods=["POST"])
def ai_tab3_explain_endpoint():
    data = request.json if (request.is_json and request.json) else request.form
    ep_data = data.get("endpoint_data", {})

    gemini_key = get_ai_setting("gemini_api_key", os.environ.get("GEMINI_API_KEY", ""))
    gemini_model = get_ai_setting("gemini_model", "gemini-3.1-flash-lite")

    advisory = ai_engine.generate_deep_endpoint_advisory(ep_data, gemini_key, model_name=gemini_model)
    return jsonify({"success": True, "advisory": advisory})

@app.route("/ai/burp/test", methods=["POST"])
def ai_burp_test():
    burp_url = request.json.get("url") if (request.is_json and request.json) else request.form.get("url")
    burp_key = request.json.get("key") if (request.is_json and request.json) else request.form.get("key")
    if not burp_url:
        burp_url = get_ai_setting("burp_api_url", "http://127.0.0.1:9876")
    if burp_key is None:
        burp_key = get_ai_setting("burp_api_key", "")

    client = ai_engine.BurpClient(base_url=burp_url, api_key=burp_key)
    result = client.test_connection()
    if result.get("status") == "connected" and result.get("active_url"):
        set_ai_setting("burp_api_url", result["active_url"])
    return jsonify(result)

@app.route("/ai/save-settings", methods=["POST"])
def ai_save_settings():
    gemini_key = request.form.get("gemini_api_key", "").strip()
    gemini_model = request.form.get("gemini_model", "gemini-3.1-flash-lite").strip()
    burp_url = request.form.get("burp_api_url", "http://127.0.0.1:9876").strip()
    burp_key = request.form.get("burp_api_key", "").strip()
    offline_mode = "1" if request.form.get("offline_heuristic_mode") else "0"

    if gemini_key:
        set_ai_setting("gemini_api_key", gemini_key)
    set_ai_setting("gemini_model", gemini_model)
    set_ai_setting("burp_api_url", burp_url)
    set_ai_setting("burp_api_key", burp_key)
    set_ai_setting("offline_heuristic_mode", offline_mode)

    flash("AI & Burp Suite settings saved successfully.", "success")
    return redirect(url_for("ai_dashboard"))

@app.route("/ai/runs/<int:run_id>/export")
def ai_export_run(run_id):
    with db() as c:
        row = c.execute("SELECT * FROM ai_runs WHERE id=?", (run_id,)).fetchone()
    if not row:
        flash("Analysis run not found.", "error")
        return redirect(url_for("ai_dashboard"))

    run_dict = dict(row)
    try:
        run_dict["data"] = json.loads(run_dict["results_json"])
    except Exception:
        run_dict["data"] = {}

    filename = f"reconforge_{run_dict['source_type']}_{run_dict['target']}_{run_id}.json"
    return Response(json.dumps(run_dict, indent=2), mimetype="application/json", headers={"Content-Disposition": f"attachment;filename={filename}"})

@app.route("/ai/runs/<int:run_id>/delete", methods=["POST"])
def ai_delete_run(run_id):
    with db() as c:
        c.execute("DELETE FROM ai_runs WHERE id=?", (run_id,))
    if request.is_json or request.headers.get("X-Requested-With") == "XMLHttpRequest":
        return jsonify({"success": True, "id": run_id})
    flash("AI analysis run deleted.", "success")
    return redirect(url_for("ai_dashboard"))

@app.route("/darkweb")
def darkweb_dashboard():
    return render_template("darkweb.html")

@app.route("/darkweb/api/stats")
def darkweb_stats():
    return jsonify(darkweb_engine.get_intel_stats())

@app.route("/darkweb/api/leaks")
def darkweb_leaks():
    page = request.args.get("page", 1, type=int)
    limit = request.args.get("limit", 50, type=int)
    domain = request.args.get("domain", "").strip() or None
    user = request.args.get("user", "").strip() or None
    return jsonify(darkweb_engine.get_intel_leaks(page, limit, domain, user))

@app.route("/darkweb/api/parse", methods=["POST"])
def darkweb_parse():
    data = request.get_json(silent=True) or {}
    folder = (data.get("folder_path") or "").strip()
    result = darkweb_engine.ingest_leak_folder(folder)

    if result.get("success"):
        try:
            cfg = get_telegram_config()
            if cfg.get("alert_leaks"):
                ins = result.get("inserted", 0)
                tel = result.get("telemetry_inserted", 0)
                cry = result.get("crypto_inserted", 0)
                send_telegram_alert(
                    f"⚡ DarkWeb Intel: Leak Ingestion Finished!\nFolder: {folder}\nCredentials Added: {ins}\nVictim Telemetry: {tel}\nCrypto Artifacts: {cry}\nTimestamp: {now()}"
                )
        except Exception as e:
            print("Telegram leak alert error:", e)

    return jsonify(result)

@app.route("/darkweb/api/clear", methods=["POST"])
def darkweb_clear():
    return jsonify(darkweb_engine.clear_intel_db())

@app.route("/darkweb/api/parse-progress")
def darkweb_parse_progress():
    return jsonify(darkweb_engine.get_ingest_progress())

@app.route("/darkweb/api/pick-folder", methods=["POST"])
def darkweb_pick_folder():
    folder = darkweb_engine.pick_folder_dialog()
    return jsonify({"folder": folder})

@app.route("/darkweb/api/top_domains")
def darkweb_top_domains():
    limit = request.args.get("limit", 100, type=int)
    return jsonify(darkweb_engine.get_all_top_domains(limit))

@app.route("/darkweb/api/check_user")
def darkweb_check_user():
    q = request.args.get("query", "").strip()
    return jsonify(darkweb_engine.check_user_breach(q))

@app.route("/darkweb/api/browse_dir", methods=["POST"])
def darkweb_browse_dir():
    data = request.get_json() or {}
    req_path = (data.get("path") or "").strip()

    if not req_path:
        import string, ctypes
        drives = []
        try:
            bitmask = ctypes.windll.kernel32.GetLogicalDrives()
            for letter in string.ascii_uppercase:
                if bitmask & (1 << (ord(letter) - 65)):
                    p = f"{letter}:\\"
                    if os.path.exists(p):
                        drives.append(p)
        except Exception:
            drives = ["C:\\", "D:\\"]
        return jsonify({"current": "", "drives": drives, "folders": [], "parent": ""})

    req_path = os.path.abspath(req_path)
    if not os.path.exists(req_path) or not os.path.isdir(req_path):
        return jsonify({"error": "Directory not found", "current": req_path, "folders": [], "parent": ""})

    folders = []
    try:
        with os.scandir(req_path) as it:
            for entry in it:
                try:
                    if entry.is_dir() and not entry.name.startswith((".", "$")):
                        folders.append(entry.name)
                except Exception:
                    continue
        folders.sort(key=lambda s: s.lower())
    except Exception as e:
        return jsonify({"error": str(e), "current": req_path, "folders": [], "parent": ""})

    parent = os.path.dirname(req_path)
    if parent == req_path:
        parent = ""  # At drive root, back goes to drives list

    return jsonify({
        "current": req_path,
        "parent": parent,
        "folders": folders,
        "drives": []
    })


# ---------------------------------------------------------------------------
# DarkWeb Telemetry & Crypto Hub API
# ---------------------------------------------------------------------------
@app.route("/darkweb/api/telemetry")
def darkweb_api_telemetry():
    limit = request.args.get("limit", 100, type=int)
    stats = darkweb_engine.get_telemetry_stats()
    records = darkweb_engine.get_telemetry_records(limit)
    return jsonify({"stats": stats, "records": records})

@app.route("/darkweb/api/crypto")
def darkweb_api_crypto():
    limit = request.args.get("limit", 100, type=int)
    records = darkweb_engine.get_crypto_records(limit)
    return jsonify({"records": records})

# ---------------------------------------------------------------------------
# Executive Threat & Assessment Report (Printable HTML / PDF Ready)
# ---------------------------------------------------------------------------
@app.route("/darkweb/report")
@app.route("/darkweb/api/report")
def darkweb_executive_report():
    stats = darkweb_engine.get_intel_stats()
    top_domains = darkweb_engine.get_all_top_domains(20)
    top_countries = stats.get("top_countries", [])
    telemetry = darkweb_engine.get_telemetry_records(50)
    crypto = darkweb_engine.get_crypto_records(50)
    return render_template("executive_report.html",
                           report_type="darkweb",
                           stats=stats,
                           top_domains=top_domains,
                           top_countries=top_countries,
                           telemetry=telemetry,
                           crypto=crypto,
                           generated_at=now())

@app.route("/targets/<int:target_id>/report")
def target_executive_report(target_id):
    with get_db() as conn:
        t = conn.execute("SELECT t.*, p.name as project_name FROM targets t JOIN projects p ON p.id = t.project_id WHERE t.id = ?", (target_id,)).fetchone()
        if not t:
            flash("Target not found", "error")
            return redirect("/recon")
        assets = conn.execute("SELECT * FROM assets WHERE target_id = ? ORDER BY id DESC", (target_id,)).fetchall()
        scans = conn.execute("SELECT * FROM scans WHERE target_id = ? ORDER BY id DESC LIMIT 20", (target_id,)).fetchall()

    asset_counts = {}
    for a in assets:
        asset_counts[a["kind"]] = asset_counts.get(a["kind"], 0) + 1

    return render_template("executive_report.html",
                           report_type="target",
                           target=dict(t),
                           assets=[dict(a) for a in assets],
                           scans=[dict(s) for s in scans],
                           asset_counts=asset_counts,
                           generated_at=now())

# ---------------------------------------------------------------------------
# Subdomain Takeover & Dangling CNAME Auditor
# ---------------------------------------------------------------------------
TAKEOVER_SIGNATURES = [
    ("GitHub Pages", "github.io", "There isn't a GitHub Pages site here", "CRITICAL"),
    ("Amazon S3", "s3.amazonaws.com", "The specified bucket does not exist", "HIGH"),
    ("Amazon S3", "s3-website", "NoSuchBucket", "HIGH"),
    ("Heroku", "herokudns.com", "No such app", "HIGH"),
    ("Heroku", "herokuapp.com", "Heroku | No such app", "HIGH"),
    ("Cloudflare", "cloudflare", "1016 Origin DNS error", "MEDIUM"),
    ("Vercel", "vercel-dns.com", "The deployment could not be found", "HIGH"),
    ("Fastly", "fastly.net", "Fastly error: unknown domain", "MEDIUM"),
    ("Shopify", "myshopify.com", "Sorry, this shop is currently unavailable", "MEDIUM"),
    ("Tumblr", "domains.tumblr.com", "Whatever you were looking for doesn't seem to exist", "LOW"),
    ("WordPress", "wordpress.com", "Do you want to register", "LOW"),
    ("Azure", "azurewebsites.net", "404 Web Site not found", "HIGH"),
]

@app.route("/targets/<int:target_id>/takeover-check", methods=["POST"])
def target_takeover_check(target_id):
    with get_db() as conn:
        t = conn.execute("SELECT * FROM targets WHERE id = ?", (target_id,)).fetchone()
        if not t:
            return jsonify({"error": "Target not found"}), 404
        subdomains = [r["value"] for r in conn.execute("SELECT value FROM assets WHERE target_id = ? AND kind = 'subdomain'", (target_id,)).fetchall()]

    if not subdomains:
        return jsonify({"success": True, "total_checked": 0, "findings": [], "message": "No subdomains discovered yet to audit."})

    findings = []
    # Test top subdomains (up to 40)
    import socket
    import urllib.request

    for sub in subdomains[:40]:
        cname_dest = None
        try:
            # Resolve canonical name
            cname_dest = socket.getfqdn(sub)
            if cname_dest == sub:
                cname_dest = None
        except Exception:
            pass

        # Probe HTTP response body for takeover signatures
        for provider, cname_kw, body_sig, sev in TAKEOVER_SIGNATURES:
            matched = False
            if cname_dest and cname_kw in cname_dest.lower():
                matched = True

            # If CNAME matched or sub matches kw, probe body
            if matched or cname_kw in sub.lower():
                try:
                    req = urllib.request.Request(f"http://{sub}", headers={"User-Agent": "Mozilla/5.0 ReconForge-Auditor/1.0"})
                    with urllib.request.urlopen(req, timeout=3) as resp:
                        body = resp.read().decode("utf-8", errors="ignore")
                        if body_sig.lower() in body.lower():
                            findings.append({
                                "subdomain": sub,
                                "cname": cname_dest or "Dangling CNAME pointer",
                                "provider": provider,
                                "signature": body_sig,
                                "severity": sev,
                                "status": "Vulnerable"
                            })
                            break
                except urllib.error.HTTPError as he:
                    try:
                        err_body = he.read().decode("utf-8", errors="ignore")
                        if body_sig.lower() in err_body.lower():
                            findings.append({
                                "subdomain": sub,
                                "cname": cname_dest or "Dangling CNAME pointer",
                                "provider": provider,
                                "signature": body_sig,
                                "severity": sev,
                                "status": "Vulnerable"
                            })
                            break
                    except Exception:
                        pass
                except Exception:
                    pass

    return jsonify({
        "success": True,
        "total_checked": len(subdomains[:40]),
        "vulnerable_count": len(findings),
        "findings": findings
    })



def _autotest_update_fn(run_id, log_entries, findings, phase, status="running", error=None):
    """Thread-safe DB updater called by AutoTester."""
    finished_at = now() if status in ("done", "error") else None
    with db() as c:
        c.execute(
            """UPDATE ai_autotests SET
                activity_log=?, findings=?, phase=?, status=?,
                finished_at=COALESCE(?, finished_at),
                error=COALESCE(?, error)
               WHERE id=?""",
            (
                json.dumps(log_entries),
                json.dumps(findings),
                phase,
                status,
                finished_at,
                error,
                run_id
            )
        )


@app.route("/ai/auto-test/run", methods=["POST"])
def ai_autotest_run():
    data   = request.get_json(silent=True) or {}
    target = (data.get("target") or "").strip()
    if not target:
        return jsonify({"error": "Target domain/URL is required."}), 400

    gemini_key   = get_ai_setting("gemini_api_key", os.environ.get("GEMINI_API_KEY", ""))
    gemini_model = get_ai_setting("gemini_model", "gemini-3.1-flash-lite")
    burp_url     = get_ai_setting("burp_api_url", "http://127.0.0.1:9876")
    burp_key     = get_ai_setting("burp_api_key", "")

    with db() as c:
        cur = c.execute(
            "INSERT INTO ai_autotests(target, status, phase, activity_log, findings, started_at) VALUES (?,?,?,?,?,?)",
            (target, "running", "starting", "[]", "[]", now())
        )
        run_id = cur.lastrowid

    tester = ai_engine.AutoTester(
        run_id      = run_id,
        target      = target,
        gemini_key  = gemini_key,
        gemini_model= gemini_model,
        burp_url    = burp_url,
        burp_key    = burp_key,
        update_fn   = _autotest_update_fn
    )

    import threading
    t = threading.Thread(target=tester.run, daemon=True)
    t.start()

    return jsonify({"run_id": run_id, "target": target, "status": "running"})


@app.route("/api/auto-test/status/<int:run_id>")
def ai_autotest_status(run_id):
    with db() as c:
        row = c.execute(
            "SELECT id, target, status, phase, activity_log, findings, started_at, finished_at, error FROM ai_autotests WHERE id=?",
            (run_id,)
        ).fetchone()
    if not row:
        return jsonify({"error": "Run not found"}), 404
    d = dict(row)
    try:
        d["activity_log"] = json.loads(d["activity_log"] or "[]")
    except Exception:
        d["activity_log"] = []
    try:
        d["findings"] = json.loads(d["findings"] or "[]")
    except Exception:
        d["findings"] = []
    return jsonify(d)



@app.route("/ai/auto-test/explain-finding", methods=["POST"])
def ai_autotest_explain():
    """Ask Gemini to explain a single finding in plain language."""
    data    = request.get_json(silent=True) or {}
    finding = data.get("finding")
    if not finding or not isinstance(finding, dict):
        return jsonify({"error": "finding object required"}), 400

    gemini_key   = get_ai_setting("gemini_api_key", os.environ.get("GEMINI_API_KEY", ""))
    gemini_model = get_ai_setting("gemini_model", "gemini-3.1-flash-lite")

    if not gemini_key:
        return jsonify({"error": "No Gemini API key configured. Add it in AI & MCP Settings."}), 400

    try:
        from google import genai
        from google.genai import types as gtypes
    except ImportError:
        return jsonify({"error": "google-genai package not installed."}), 500

    prompt = f"""You are a senior penetration tester explaining a security finding to a developer.

Finding details:
- Title: {finding.get("title", "")}
- Severity: {finding.get("severity", "")}
- Affected endpoint: {finding.get("endpoint", "")}
- CWE: {finding.get("cwe", "N/A")}
- Description: {finding.get("description", "")}
- Evidence (request/response snippet): {finding.get("evidence", "")}

Write a plain-language explanation covering exactly 3 sections with these exact headings:
**What is this vulnerability?**
(Explain the vulnerability class in 2-3 sentences accessible to a developer.)

**Why did this specific test trigger it?**
(Explain what the scanner found, what request was sent, what response confirmed it.)

**How was it detected?**
(Explain the technique used: e.g. payload injection, timing analysis, header inspection, etc.)

Be concise, specific, and direct. No bullet points within sections. Total response under 200 words."""

    try:
        client = genai.Client(api_key=gemini_key)
        resp = client.models.generate_content(
            model=gemini_model,
            contents=prompt,
            config=gtypes.GenerateContentConfig(temperature=0.3)
        )
        explanation = resp.text or ""
        return jsonify({"explanation": explanation})
    except Exception as e:
        return jsonify({"error": f"Gemini error: {str(e)[:200]}"}), 500

@app.route("/ai/chat/message", methods=["POST"])
def ai_chat_message():
    """Contextual AI Security Chat endpoint for any item across ReconForge."""
    data = request.get_json(silent=True) or {}
    item = data.get("item") or {}
    messages_raw = data.get("messages") or []

    if not messages_raw:
        return jsonify({"error": "No messages provided"}), 400

    gemini_key = get_ai_setting("gemini_api_key", os.environ.get("GEMINI_API_KEY", ""))
    gemini_model = get_ai_setting("gemini_model", "gemini-3.1-flash-lite")

    if not gemini_key:
        return jsonify({"error": "No Gemini API key configured. Add it in AI & MCP Settings."}), 400

    try:
        from google import genai
        from google.genai import types as gtypes
    except ImportError:
        return jsonify({"error": "google-genai package not installed."}), 500

    item_type = item.get("type", "Security Item")
    item_title = item.get("title", "Untitled")
    item_subtitle = item.get("subtitle", "")
    item_data = item.get("data", {})

    context_lines = [
        "You are ReconForge Contextual AI Copilot, an expert offensive application security and penetration testing assistant.",
        "You are embedded directly into ReconForge attack surface management platform.",
        f"The user is inspecting a specific {item_type} during an authorized assessment.",
        f"Item Title / Target: {item_title}",
        f"Item Type: {item_type}"
    ]
    if item_subtitle:
        context_lines.append(f"Subtitle / Endpoint: {item_subtitle}")

    context_lines.append("Item Technical Details & Evidence:")
    if isinstance(item_data, dict):
        for k, v in item_data.items():
            if v is not None and v != "":
                str_v = str(v)
                if len(str_v) > 650:
                    str_v = str_v[:650] + "... [truncated]"
                context_lines.append(f"- {k}: {str_v}")
    elif isinstance(item_data, list):
        context_lines.append(f"List items: {str(item_data)[:650]}")
    elif item_data:
        context_lines.append(str(item_data)[:650])

    context_lines.extend([
        "",
        "Instructions for your response:",
        "1. Focus directly on this item and its specific context (endpoint, vulnerability, parameters, evidence).",
        "2. Assist with: vulnerability explanation, curl commands / Burp Repeater reproduction, manual verification steps, false positive indicators, exploitability, and code-level remediation.",
        "3. Format cleanly in Markdown with bold key terms, short paragraphs, bullet points, and fenced code blocks for commands.",
        "4. Be concise, technical, precise, and actionable. Do not output disclaimers or repetitive boilerplate."
    ])

    system_instruction = "\n".join(context_lines)

    contents = []
    for m in messages_raw:
        role = "user" if m.get("role") == "user" else "model"
        text = (m.get("content") or "").strip()
        if text:
            contents.append(gtypes.Content(role=role, parts=[gtypes.Part.from_text(text=text)]))

    if not contents:
        return jsonify({"error": "No valid message contents"}), 400

    try:
        client = genai.Client(api_key=gemini_key)
        resp = client.models.generate_content(
            model=gemini_model,
            contents=contents,
            config=gtypes.GenerateContentConfig(
                system_instruction=system_instruction,
                temperature=0.3
            )
        )
        reply = resp.text or ""
        return jsonify({"reply": reply})
    except Exception as e:
        return jsonify({"error": f"Gemini error: {str(e)[:250]}"}), 500

@app.route("/ai/auto-test/<int:run_id>/delete", methods=["POST"])
def ai_autotest_delete(run_id):
    with db() as c:
        c.execute("DELETE FROM ai_autotests WHERE id=?", (run_id,))
    return jsonify({"success": True, "id": run_id})



if __name__ == "__main__":
    import os, sys
    port = os.environ.get("RECON_PORT") or os.environ.get("PORT")
    if len(sys.argv) > 1 and sys.argv[1].isdigit():
        port = sys.argv[1]
    port = int(port) if port else pick_free_port()
    os.environ["RECON_PORT"] = str(port)
    os.environ.setdefault("RECON_PORT_FIXED", str(port))
    os.environ.setdefault("DARKWEB_PORT_FIXED", str(pick_free_port(exclude=(port,))))
    debug_mode = os.environ.get("FLASK_DEBUG", "0") in ("1", "true", "True")
    print(f"[*] ReconForge running on http://127.0.0.1:{port}/")
    app.run(host="127.0.0.1", port=port, debug=debug_mode)
