import os, sys, subprocess, time

print("=" * 60)
print("🚀 Starting ReconForge (Port 5000) & DarkWeb Intel (Port 5001)...")
print("=" * 60)

root = os.path.dirname(os.path.abspath(__file__))
venv_python = os.path.join(root, ".venv", "Scripts", "python.exe")
python_bin = venv_python if os.path.isfile(venv_python) else sys.executable
from ports import pick_two_free_ports

recon_port, dark_port = pick_two_free_ports()

# 1. Start ReconForge on the first free port from the pool
env_recon = os.environ.copy()
env_recon["RECON_PORT"] = str(recon_port)
env_recon["RECON_PORT_FIXED"] = str(recon_port)
env_recon["DARKWEB_PORT_FIXED"] = str(dark_port)
recon_proc = subprocess.Popen(
    [python_bin, os.path.join(root, "app.py"), str(recon_port)], env=env_recon
)

time.sleep(1)

# 2. Start DarkWeb Engine on the next free port from the pool
env_dark = os.environ.copy()
env_dark["DARKWEB_PORT"] = str(dark_port)
env_dark["RECON_PORT"] = str(dark_port)
env_dark["RECON_PORT_FIXED"] = str(recon_port)
env_dark["DARKWEB_PORT_FIXED"] = str(dark_port)
dark_proc = subprocess.Popen([python_bin, os.path.join(root, "darkweb_server.py")], env=env_dark)

print("\n✅ Both servers are now ACTIVE!")
print(f"👉 ReconForge Workspace: http://127.0.0.1:{recon_port}/")
print(f"👉 DarkWeb Intelligence: http://127.0.0.1:{dark_port}/darkweb")
print("=" * 60)
print("Press CTRL+C to stop both servers at any time.\n")

try:
    recon_proc.wait()
    dark_proc.wait()
except KeyboardInterrupt:
    print("\nStopping both servers...")
    recon_proc.terminate()
    dark_proc.terminate()
