# AeroWings DarkWeb (standalone)

DarkWeb-only build. The original dual ReconForge + DarkWeb project is not part of this repo.

## Run (Windows)

1. Double-click `AeroWings.exe`.
2. It opens `http://127.0.0.1:5010/darkweb` in your browser.
3. An AeroWings icon appears in the system tray. **Right-click → Exit** to stop the server and free port 5010.

If Python 3 is not installed, install it from https://www.python.org/downloads/ and enable **Add Python to PATH**. On first run the launcher checks dependencies and runs `pip install -r requirements.txt` automatically (log: `aerowings_setup.log`).

## Fixed port

DarkWeb always uses **5010** when it is free. Reopening the app reuses the already-running server instead of starting a new one on 5011/5012. `AeroWings.exe /stop` (or `stop.bat`) stops the server and releases the port.

## Notes

- Local only: binds to `127.0.0.1`.
- Databases are created empty on first run; no leaked data is bundled.
- Not intended for production or public exposure.
