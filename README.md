# ReconForge

ReconForge is a local, single-user recon workspace built with Python + Flask + SQLite. It is designed for assets you own or have explicit permission to test.

## First run (Windows)
1. Install Python 3.11+ from https://www.python.org/downloads/ and enable **Add Python to PATH**.
2. Install Go-based recon tools you intend to use (e.g. Subfinder, httpx, dnsx, naabu, katana) and/or ffuf, gobuster, dirsearch. Make sure each executable is on PATH.
3. Double-click `run_windows.bat`. The first run creates `.venv`, installs Flask, and starts the local web server.
4. Open the URL printed in the console / shown in the AeroWings control center. Ports are picked dynamically from `ports.py` (5000 and 5001 are tried first, then the first free port in the pool), so the app never fails because a port is reserved by Windows.
5. Create a project, add an authorized domain, then run one tool at a time. Use Fuzzing to select a saved target and enter a URL under that domain.

## Important notes
- The UI can display which supported CLI tools are available on PATH. A missing binary is recorded as a failed run rather than pretending a scan worked.
- SQLite database is created at `data/reconforge.db`.
- Tool adapters may need adjustment for the installed version of a CLI tool. This is an early functional foundation, not a complete implementation of every item from the previous tool inventory.
- Scan and fuzz runs currently execute synchronously, so keep the app local and do not expose it to the internet. Background job queue, authentication, cancellation, and output parsing improvements are future work.
- Wordlists: common/large modes look for standard SecLists/dirb paths; custom mode expects a local absolute path.
- Some tools require their own runtime (for example Go binaries) and are not installed by pip.
- The app binds to `127.0.0.1` only by default.
