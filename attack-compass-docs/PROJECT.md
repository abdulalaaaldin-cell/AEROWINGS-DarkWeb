# Attack Compass — Living Architecture & Project Documentation

> **Status**: Feature Implemented & Production-Ready  
> **Last Updated**: 2026-11-16  
> **Module**: ReconForge Attack Compass (`/compass`)

---

## 1. Origin and Background (Historical Record)

*This section represents the origin of Attack Compass and serves as a permanent historical record. Do not rewrite; only append dated corrections if facts here are found to be inaccurate.*

- **How the idea started**: An external EASM-style reconnaissance and surface analysis was run manually against a reference target (`wolt.com`), fully passive and unauthenticated (tools used: `subfinder`, `crt.sh`, `dnsx`, `httpx`, `curl`, `python3`, `jq`). Rather than simply dumping thousands of URLs and subdomains, the exercise proved that manual analysis can rapidly isolate high-value starting points. It produced actionable leads (explicitly **not** confirmed vulnerabilities), each accompanied by a confidence assessment:
  - **File Upload (HIGH)**: Presigned-URL / S3 upload logic identified in client bundles (potential vectors: MIME type confusion, SVG polyglot execution, IDOR on object keys / resource identifiers).
  - **CSRF (MED-HIGH)**: State-changing mutation endpoints found paired with session cookies lacking proper `SameSite` constraints (`SameSite=None` without defensive custom request headers).
  - **XSS (MEDIUM)**: Broadcast/window `postMessage` listeners implemented without `event.origin` verification, plus client-side sinks (`innerHTML`, `eval`, `location.href`).
  - **SSRF (LOW-MED)**: Suspected open-redirect / backend fetch patterns via parameter signatures such as `redirect_uri`, `next`, `url`, `p_url`, and `return_to`.

- **Naming journey**:
  - Initially conceived as **"Attack Surface Mapper"**.
  - Industry research into market categories highlighted **EASM** (*External Attack Surface Management* — Microsoft Defender EASM, Palo Alto Cortex Xpanse, Censys, CyCognito).
  - Evaluated names: `SurfaceScope`, `Blindspot`, `Recon Atlas`, `Recon Compass`.
  - Rejected any name incorporating "Recon" to prevent confusion with ReconForge’s existing **Discovery / Recon** section.
  - Final decision: **Attack Compass**. The metaphor highlights directional guidance and prioritization ("Which target and which vulnerability class should I test first?") rather than passive cartography.

- **Key architectural pivot**:
  - Initially, Attack Compass was scoped to bundle its own internal reconnaissance tools and execute discovery from scratch.
  - Review of the ReconForge core revealed that subdomains, DNS resolution, port scans, and URL collection were already robustly implemented (`subfinder`, `assetfinder`, `httpx`, `dnsx`, `gau`, `waybackurls`, `katana`, `naabu`).
  - **Pivot**: Attack Compass was repositioned as an **intelligent analysis, synthesis, and prioritization layer** positioned directly on top of ReconForge’s asset inventory. Recon is orchestrated dynamically only when existing data is missing or stale, eliminating redundant network overhead.

- **Two-tier split decision**:
  - The feature originally envisioned evaluating all vulnerability categories in a single automated pass.
  - Expanding the scope to include SQL Injection, Path Traversal / LFI, Security Misconfiguration, and active Sensitive Information Disclosure were added to scope, research showed that mixing passive inspection and active requests in one opaque run violates user trust and risks scanning out of scope or triggering alerts without clear consent. They were strictly split into Tier 1 (Passive, read-only, default) and Tier 2 (Active probing, opt-in, separate consent, separate trigger).

---

## 2. Current Architecture

### 2.1 Placement within ReconForge
- **Overview (`/`)**: Executive attack surface statistics and tool status.
- **Attack Compass (`/compass`)**: Autonomous triage engine answering: *"Where should I test first, and for which vulnerability class?"*
- **Recon Hub (`/recon`)**: Dedicated reconnaissance operations center with full-fidelity pipeline controls (Fast ~45s vs Deep ~3-5m), live execution tracker, and comprehensive asset inventory data grid with real-time target switching toolbar.
- **Projects (`/projects`)**: Scope organizational containers.
- **Fuzzing Lab (`/fuzzing`)**: Targeted route and parameter fuzzing with `ffuf`, `gobuster`, and `dirsearch`.
- **History (`/history`)**: Permanent execution audit log.
- **Tools (`/tools`)**: Binary health and PATH discovery registry.

---

## 3. UI and Visual Refinement

- **Zero Emojis**: Removed all emoji icons (`🧭`, etc.) across all templates. Replaced with razor-sharp SVG vector stroke icons.
- **Target Switcher Toolbar**: Embedded directly in the Recon tab to switch between targets instantly.
- **Performance**: Canvas graph removed for maximum rendering speed and clarity; dynamic client-side text search and severity filter pills added.
- **Desktop Information Package**: Complete documentation and 1-click launcher located on Desktop at `C:\Users\ziada\Desktop\ReconForge-Project-Info\`.

---

## 4. Operational Workflow & Testing State Enhancements

### 4.1 Logical Workflow Navigation
The primary sidebar navigation has been reordered to match the exact mental model and penetration testing sequence from start to finish:
1. **Projects (`/projects`)** — Step 1: Define project boundary, client engagement, and root domains in scope (placed at the top).
2. **Recon (`/recon`)** — Step 2: Automated multi-engine attack surface discovery (Fast vs. Deep modes).
3. **Compass (`/compass`)** — Step 3: Autonomous triage, passive AST analysis, secret extraction, and lead ranking.
4. **Fuzzing (`/fuzzing`)** — Step 4: Targeted active directory and parameter fuzzing across root domains and any discovered subdomains.
5. **History (`/history`)** — Step 5: Complete audit trail of all background executions and CLI output logs.
6. **Overview (`/`)** — Step 6: Platform-wide telemetry, aggregate stats, and surface coverage.
7. **Tools (`/tools`)** — Step 7: Tool binary health checks and PATH status.

### 4.2 High-Contrast Severity Filter Pills
- Resolved readability defects where buttons had white backgrounds and washed-out text.
- Re-architected `.table-tab` and `.sev-pill` with dark cybersecurity styling (`#09131d`), crisp borders (`1px solid #1a2a3a`), WCAG AAA high-contrast color badges, and luminous active states (`#ff3366` Critical, `#ff7043` High, `#ffca28` Medium, `#38bdf8` Low, `#00ff88` All Severity).

### 4.3 Subdomain Fuzzing & SecLists Presets
- Lifted root-domain restriction in the Fuzzing Lab (`/fuzzing/run`). Users can now target **any subdomain** (e.g., `https://api.wolt.com`, `https://team.wolt.com`, `https://admin.staging.domain.com:8443`) belonging to the authorized target domain.
- Added interactive **Host / Subdomain Quick Selector** in `fuzzing.html` populated directly from discovered live hosts and subdomains.
- Integrated comprehensive SecLists wordlists located in `data/wordlists/`:
  - `SecLists Common` (4,752 paths)
  - `SecLists Big` (20,481 paths)
  - `SecLists Directory 2.3 Medium` (220,560 paths)
  - `SecLists API Endpoints` (295 REST/GraphQL routes)
  - `Burp Parameter Names` (6,453 query and body parameters)
- Installed `dirsearch v0.5.0` to accompany `ffuf` and `gobuster`.

### 4.4 Discovered Assets Testing State ("Mark as Tested")
- Enhanced `assets` database schema with `tested INTEGER DEFAULT 0` column.
- Added API endpoints: `POST /api/assets/<id>/toggle-tested` and `POST /api/assets/bulk-tested`.
- Integrated interactive `[○ Untested]` / `[✓ Tested]` status pill buttons directly in the Discovered Assets table in `target_detail.html`.
- Added `Untested` and `Tested` filter tabs with real-time count badges, allowing analysts to immediately filter for untested assets during assessments.
- Added one-click `✓ Mark Visible as Tested` batch action.
