<table>
  <tr>
    <td><img src="static/img/logo.png" alt="AEROWINGS" width="120"></td>
    <td>&nbsp;&nbsp;<h1>AEROWINGS DarkWeb</h1></td>
  </tr>
</table>

DarkWeb-only standalone build.

![AEROWINGS DarkWeb interface](screenshot.png)

## Run (Windows)

1. Double-click `AEROWINGS.exe`.
2. It opens `http://127.0.0.1:5010/darkweb` in your browser.
3. An AEROWINGS icon appears in the system tray. **Right-click → Exit** stops the server and frees port 5010.

The `runtime` folder contains a portable Python with all dependencies already installed — **no Python installation and no internet connection are needed**. Keep `runtime` next to `AEROWINGS.exe`. If the runtime folder is missing, the launcher falls back to a local Python 3 installation and installs requirements automatically (log: `aerowings_setup.log`).

## Fixed port

DarkWeb always uses **5010** when it is free. Reopening the app reuses the already-running server instead of starting a new one on 5011/5012. `AEROWINGS.exe /stop` (or `stop.bat`) stops the server and releases the port.

## Notes

- Local only: binds to `127.0.0.1`.
- Databases are created empty on first run; no leaked data is bundled.
- Not intended for production or public exposure.
