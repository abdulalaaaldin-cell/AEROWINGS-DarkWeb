import os
import re
import sqlite3

INTEL_DB_PATH = os.path.join(os.path.dirname(__file__), "data", "threat_intel.db")

def get_db():
    os.makedirs(os.path.dirname(INTEL_DB_PATH), exist_ok=True)
    conn = sqlite3.connect(INTEL_DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn

def init_intel_db():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS leaks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            url TEXT,
            username TEXT,
            password TEXT,
            country TEXT,
            source_channel TEXT,
            source_file TEXT,
            date_added TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE UNIQUE INDEX IF NOT EXISTS idx_leaks_unique 
        ON leaks(domain, username, password)
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS victim_telemetry (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            ip TEXT,
            country TEXT,
            os_build TEXT,
            cpu TEXT,
            gpu TEXT,
            pc_user TEXT,
            source_file TEXT,
            date_logged TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS crypto_artifacts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            wallet_type TEXT,
            file_path TEXT,
            extracted_data TEXT,
            source_archive TEXT,
            date_logged TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()

def pick_folder_dialog():
    """Opens a native Windows folder picker dialog and returns the chosen folder path."""
    import subprocess, sys
    root = os.path.dirname(os.path.abspath(__file__))
    venv_py = os.path.join(root, ".venv", "Scripts", "python.exe")
    py = venv_py if os.path.isfile(venv_py) else sys.executable
    script = os.path.join(root, "pick_folder.py")
    try:
        p = subprocess.run([py, script], capture_output=True, text=True, timeout=120)
        lines = [l.strip() for l in p.stdout.splitlines() if l.strip()]
        return lines[-1] if lines else ""
    except Exception as e:
        print("Folder picker exception:", e)
        return ""

def parse_password_file(file_path):
    extracted_data = []
    current_item = {}

    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    if current_item and "domain" in current_item and ("user" in current_item or "password" in current_item):
                        extracted_data.append(current_item)
                    current_item = {}
                    continue

                lower_line = line.lower()
                if lower_line.startswith("host:") or lower_line.startswith("url:"):
                    url = line.split(":", 1)[1].strip()
                    domain = re.sub(r"https?://(www\.)?", "", url, flags=re.I).split("/")[0].split(":")[0].strip()
                    if domain:
                        current_item["domain"] = domain
                        current_item["url"] = url

                elif lower_line.startswith("login:") or lower_line.startswith("username:") or lower_line.startswith("user:"):
                    user = line.split(":", 1)[1].strip()
                    user = re.sub(r'[-+]*\s*(t\.me|https://t\.me|Telegram:).*', '', user, flags=re.I).strip()
                    user = re.sub(r'[-+]{2,}', '', user).strip()
                    for noisy in ["Qwerty9999000", "link_tg_data", "be_st_data", "rmsopss", "clou_d123", "masonebrute"]:
                        user = user.replace(noisy, "").strip()
                    current_item["user"] = user

                elif lower_line.startswith("password:") or lower_line.startswith("pass:"):
                    pwd = line.split(":", 1)[1].strip()
                    current_item["password"] = pwd

            if current_item and "domain" in current_item:
                extracted_data.append(current_item)

    except Exception as e:
        print(f"Error parsing file {file_path}: {e}")

    return extracted_data

_ingest_progress = {
    "active": False,
    "progress_pct": 0,
    "current_stage": "",
    "total_files": 0,
    "processed_files": 0,
    "found_records": 0,
    "inserted": 0,
    "duplicates": 0,
    "done": False,
    "error": None
}

def get_ingest_progress():
    return dict(_ingest_progress)

def ingest_leak_folder(folder_path):
    """
    Scans folder_path for password text files, extracts credentials,
    and inserts into database with strict deduplication and real-time progress.
    """
    global _ingest_progress
    _ingest_progress = {
        "active": True,
        "progress_pct": 5,
        "current_stage": "Scanning directory structure and indexing files...",
        "total_files": 0,
        "processed_files": 0,
        "found_records": 0,
        "inserted": 0,
        "duplicates": 0,
        "done": False,
        "error": None
    }

    if not os.path.isdir(folder_path):
        _ingest_progress["active"] = False
        _ingest_progress["error"] = f"Folder not found: {folder_path}"
        return {"success": False, "error": f"Folder not found: {folder_path}"}

    try:
        init_intel_db()

        valid_files = []
        telemetry_files = []
        crypto_hits = []

        for root, dirs, files in os.walk(folder_path):
            # Check directory names for crypto wallets
            root_lower = root.lower()
            if any(w in root_lower for w in ["wallet", "metamask", "exodus", "atomic", "phantom", "solana", "tdata", "telegram"]):
                wallet_name = "MetaMask" if "metamask" in root_lower else ("Telegram Session" if "tdata" in root_lower or "telegram" in root_lower else "Cryptocurrency Wallet")
                crypto_hits.append({
                    "type": wallet_name,
                    "path": root,
                    "data": f"Session / Vault directory ({len(files)} files found)"
                })

            for f in files:
                f_lower = f.lower()
                full_p = os.path.join(root, f)
                if f.endswith(".txt") and "password" in f_lower:
                    valid_files.append(full_p)
                elif any(sys_kw in f_lower for sys_kw in ["userinformation", "system_info", "system.txt", "info.txt"]):
                    telemetry_files.append(full_p)
                elif any(w_kw in f_lower for w_kw in ["seed", "wallet", "recovery", "phrase", "metamask"]):
                    crypto_hits.append({
                        "type": "Seed / Recovery Key",
                        "path": full_p,
                        "data": f"Found key storage file: {f}"
                    })

        if not valid_files:
            for root, dirs, files in os.walk(folder_path):
                for f in files:
                    if f.endswith(".txt") and f not in [os.path.basename(tf) for tf in telemetry_files]:
                        valid_files.append(os.path.join(root, f))

        total_valid = len(valid_files)
        _ingest_progress["total_files"] = total_valid
        _ingest_progress["progress_pct"] = 15
        _ingest_progress["current_stage"] = f"Discovered {total_valid} password text file(s)..."

        if not valid_files:
            _ingest_progress["active"] = False
            _ingest_progress["error"] = "No relevant text files found in specified directory."
            return {"success": False, "error": "No relevant text files found in specified directory."}

        all_records = []
        for idx, fpath in enumerate(valid_files):
            records = parse_password_file(fpath)
            all_records.extend(records)
            _ingest_progress["processed_files"] = idx + 1
            _ingest_progress["found_records"] = len(all_records)
            _ingest_progress["progress_pct"] = min(75, 15 + int(((idx + 1) / max(1, total_valid)) * 60))
            _ingest_progress["current_stage"] = f"Parsing {idx + 1}/{total_valid} files ({len(all_records)} credentials found)..."

        if not all_records:
            _ingest_progress["active"] = False
            _ingest_progress["error"] = "Found files, but no credential lines matched standard formats."
            return {"success": False, "error": "Found files, but no credential lines matched standard formats."}

        _ingest_progress["progress_pct"] = 80
        _ingest_progress["current_stage"] = "Extracting victim machine telemetry and crypto artifacts..."

        folder_name = os.path.basename(folder_path.rstrip("/\\")) or "LEAK DATA"

        # Insert with INSERT OR IGNORE to automatically prevent duplicates
        conn = get_db()
        cursor = conn.cursor()
        
        cursor.execute("SELECT COUNT(*) FROM leaks")
        count_before = cursor.fetchone()[0]

        insert_rows = [
            (
                item.get("domain", "").lower(),
                item.get("url", ""),
                item.get("user", ""),
                item.get("password", ""),
                "Unknown",
                "LEAK DATA",
                folder_name
            )
            for item in all_records
            if item.get("domain")
        ]

        _ingest_progress["progress_pct"] = 88
        _ingest_progress["current_stage"] = f"Writing {len(insert_rows)} credentials into database with deduplication..."

        cursor.executemany("""
            INSERT OR IGNORE INTO leaks (domain, url, username, password, country, source_channel, source_file)
            VALUES (?, ?, ?, ?, ?, ?, ?)
        """, insert_rows)

        # Insert Telemetry
        for tf in telemetry_files:
            t_data = parse_system_info_file(tf)
            cursor.execute("""
                INSERT INTO victim_telemetry (ip, country, os_build, cpu, gpu, pc_user, source_file)
                VALUES (?, ?, ?, ?, ?, ?, ?)
            """, (
                t_data["ip"], t_data["country"], t_data["os_build"],
                t_data["cpu"], t_data["gpu"], t_data["pc_user"],
                os.path.basename(tf)
            ))

        # Insert Crypto Artifacts
        for ch in crypto_hits:
            cursor.execute("""
                INSERT INTO crypto_artifacts (wallet_type, file_path, extracted_data, source_archive)
                VALUES (?, ?, ?, ?)
            """, (
                ch["type"], ch["path"], ch["data"], folder_name
            ))

        conn.commit()

        cursor.execute("SELECT COUNT(*) FROM leaks")
        count_after = cursor.fetchone()[0]
        conn.close()

        newly_inserted = count_after - count_before
        duplicates_skipped = len(insert_rows) - newly_inserted

        _ingest_progress["progress_pct"] = 100
        _ingest_progress["active"] = False
        _ingest_progress["done"] = True
        _ingest_progress["inserted"] = newly_inserted
        _ingest_progress["duplicates"] = duplicates_skipped
        _ingest_progress["current_stage"] = f"Complete: {newly_inserted} inserted ({duplicates_skipped} duplicates skipped)"

        return {
            "success": True,
            "total_parsed": len(insert_rows),
            "inserted": newly_inserted,
            "skipped_duplicates": max(0, duplicates_skipped),
            "total_in_db": count_after,
            "telemetry_inserted": len(telemetry_files),
            "crypto_inserted": len(crypto_hits)
        }

    except Exception as exc:
        _ingest_progress["active"] = False
        _ingest_progress["error"] = str(exc)
        return {"success": False, "error": str(exc)}

def get_intel_stats():
    init_intel_db()
    conn = get_db()
    cursor = conn.cursor()
    
    cursor.execute("SELECT COUNT(*) FROM leaks")
    total = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(DISTINCT domain) FROM leaks")
    unique_domains = cursor.fetchone()[0]

    cursor.execute("""
        SELECT domain, COUNT(*) as count FROM leaks
        GROUP BY domain ORDER BY count DESC LIMIT 5
    """)
    top_domains = [tuple(row) for row in cursor.fetchall()]

    cursor.execute("""
        SELECT country, COUNT(*) as count FROM leaks
        WHERE country IS NOT NULL AND country != '' AND country != 'Unknown'
        GROUP BY country ORDER BY count DESC LIMIT 5
    """)
    top_countries = [tuple(row) for row in cursor.fetchall()]

    conn.close()
    return {
        "total_records": total,
        "unique_domains": unique_domains,
        "top_domains": top_domains,
        "top_countries": top_countries
    }

def get_all_top_domains(limit=100):
    init_intel_db()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT domain, COUNT(*) as count FROM leaks
        WHERE domain IS NOT NULL AND domain != ''
        GROUP BY domain ORDER BY count DESC LIMIT ?
    """, (limit,))
    rows = [tuple(row) for row in cursor.fetchall()]
    conn.close()
    return rows

def check_user_breach(query):
    if not query:
        return []
    init_intel_db()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, domain, url, username, password, country, date_added
        FROM leaks
        WHERE username LIKE ? OR url LIKE ?
        ORDER BY id DESC LIMIT 100
    """, (f"%{query}%", f"%{query}%"))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows

def get_intel_leaks(page=1, limit=50, domain=None, user=None):
    init_intel_db()
    conn = get_db()
    cursor = conn.cursor()

    conditions = []
    params = []

    if domain:
        conditions.append("domain LIKE ?")
        params.append(f"%{domain}%")

    if user:
        conditions.append("(username LIKE ? OR url LIKE ?)")
        params.extend([f"%{user}%", f"%{user}%"])

    where_clause = ""
    if conditions:
        where_clause = "WHERE " + " AND ".join(conditions)

    count_query = f"SELECT COUNT(*) FROM leaks {where_clause}"
    cursor.execute(count_query, params)
    total = cursor.fetchone()[0]

    offset = (page - 1) * limit
    data_query = f"""
        SELECT id, domain, url, username, password, country, source_channel, source_file, date_added
        FROM leaks
        {where_clause}
        ORDER BY id DESC
        LIMIT ? OFFSET ?
    """
    cursor.execute(data_query, params + [limit, offset])
    rows = cursor.fetchall()

    data = [dict(row) for row in rows]
    conn.close()

    return {
        "total": total,
        "page": page,
        "limit": limit,
        "data": data
    }

def clear_intel_db():
    init_intel_db()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("DELETE FROM leaks"); cursor.execute("DELETE FROM victim_telemetry"); cursor.execute("DELETE FROM crypto_artifacts");
    cursor.execute("DELETE FROM sqlite_sequence WHERE name='leaks'")
    conn.commit()
    cursor.execute("VACUUM")
    conn.close()
    return {"success": True}

def parse_system_info_file(file_path):
    """Extracts victim machine specifications, hardware, and IP telemetry."""
    info = {
        "ip": "Unknown",
        "country": "Unknown",
        "os_build": "Unknown",
        "cpu": "Unknown",
        "gpu": "Unknown",
        "pc_user": "Unknown"
    }
    try:
        with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip()
                if not line:
                    continue
                lower = line.lower()
                if any(lower.startswith(k) for k in ["ip:", "client ip:", "ip address:"]):
                    info["ip"] = line.split(":", 1)[1].strip()
                elif any(lower.startswith(k) for k in ["country:", "location:", "geolocation:"]):
                    info["country"] = line.split(":", 1)[1].strip()
                elif any(lower.startswith(k) for k in ["os:", "operating system:", "windows:", "build:"]):
                    info["os_build"] = line.split(":", 1)[1].strip()
                elif any(lower.startswith(k) for k in ["cpu:", "processor:"]):
                    info["cpu"] = line.split(":", 1)[1].strip()
                elif any(lower.startswith(k) for k in ["gpu:", "graphics:", "display:"]):
                    info["gpu"] = line.split(":", 1)[1].strip()
                elif any(lower.startswith(k) for k in ["user:", "username:", "user name:", "computer name:"]):
                    info["pc_user"] = line.split(":", 1)[1].strip()
    except Exception as e:
        print(f"Error parsing system info {file_path}: {e}")
    return info

def get_telemetry_records(limit=100):
    init_intel_db()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, ip, country, os_build, cpu, gpu, pc_user, source_file, date_logged
        FROM victim_telemetry
        ORDER BY id DESC LIMIT ?
    """, (limit,))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows

def get_crypto_records(limit=100):
    init_intel_db()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT id, wallet_type, file_path, extracted_data, source_archive, date_logged
        FROM crypto_artifacts
        ORDER BY id DESC LIMIT ?
    """, (limit,))
    rows = [dict(row) for row in cursor.fetchall()]
    conn.close()
    return rows

def get_telemetry_stats():
    init_intel_db()
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT COUNT(*) FROM victim_telemetry")
    total_machines = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(*) FROM crypto_artifacts")
    total_crypto = cursor.fetchone()[0]

    cursor.execute("SELECT COUNT(DISTINCT ip) FROM victim_telemetry WHERE ip != 'Unknown'")
    unique_ips = cursor.fetchone()[0]

    cursor.execute("""
        SELECT os_build, COUNT(*) as count FROM victim_telemetry
        WHERE os_build != 'Unknown' GROUP BY os_build ORDER BY count DESC LIMIT 5
    """)
    top_os = [tuple(row) for row in cursor.fetchall()]
    conn.close()

    return {
        "total_machines": total_machines,
        "total_crypto": total_crypto,
        "unique_ips": unique_ips,
        "top_os": top_os
    }
