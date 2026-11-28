import os
import sys
import time
import socket
import subprocess
import webbrowser
import threading
import ctypes
from ports import pick_free_port, pick_two_free_ports
import tkinter as tk
from tkinter import ttk, messagebox

# Set explicit AppUserModelID so Windows Taskbar recognizes AeroWings as an independent app
# and binds its custom icon directly to the Taskbar and Alt+Tab switcher instead of Python/Notion
try:
    myappid = 'aerowings.security.operations.launcher.v1'
    ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(myappid)
except Exception:
    pass

WORKSPACE_DIR = os.path.dirname(os.path.abspath(__file__))
VENV_PYTHON = os.path.join(WORKSPACE_DIR, ".venv", "Scripts", "python.exe")
if not os.path.exists(VENV_PYTHON):
    VENV_PYTHON = sys.executable

STARTUP_DIR = os.path.join(os.environ.get("APPDATA", ""), r"Microsoft\Windows\Start Menu\Programs\Startup")
STARTUP_LNK = os.path.join(STARTUP_DIR, "AeroWings.lnk")
DESKTOP_DIR = os.path.join(os.environ.get("USERPROFILE", ""), "Desktop")
DESKTOP_LNK = os.path.join(DESKTOP_DIR, "AeroWings.lnk")

def is_port_in_use(port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.25)
            return s.connect_ex(('127.0.0.1', port)) == 0
    except Exception:
        return False

def kill_port(port):
    try:
        output = subprocess.check_output(
            f'netstat -ano | findstr :{port}',
            shell=True,
            text=True,
            stderr=subprocess.DEVNULL
        )
        pids = set()
        for line in output.strip().splitlines():
            parts = line.strip().split()
            if len(parts) >= 5 and "LISTENING" in line:
                pid = parts[-1]
                if pid.isdigit() and int(pid) > 0:
                    pids.add(pid)
        for pid in pids:
            subprocess.run(["taskkill", "/F", "/PID", pid], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    except Exception:
        pass

class ReconForgeDualLauncher(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("AeroWings Control Center · مركز التحكم بالمنظومة")
        self.geometry("560x650")
        self.resizable(False, False)
        self.configure(bg="#070a0f")

        # Set application window icon and Taskbar icon
        ico_path = os.path.join(WORKSPACE_DIR, "static", "img", "logo.ico")
        png_path = os.path.join(WORKSPACE_DIR, "static", "img", "logo_64.png")
        if not os.path.exists(png_path):
            png_path = os.path.join(WORKSPACE_DIR, "static", "img", "logo_40.png")

        if os.path.exists(ico_path):
            try:
                self.iconbitmap(default=ico_path)
            except Exception:
                try:
                    self.iconbitmap(ico_path)
                except Exception:
                    pass

        if os.path.exists(png_path):
            try:
                self._app_taskbar_icon = tk.PhotoImage(file=png_path)
                self.iconphoto(True, self._app_taskbar_icon)
            except Exception:
                pass

        self.recon_proc = None
        self.dark_proc = None

        # Ports are chosen dynamically from the shared pool at start time.
        # 5000/5001 stay first in the pool and are reused if Windows frees them.
        self.recon_port = None
        self.dark_port = None

        self.setup_ui()
        self.poll_ports()
        self.protocol("WM_DELETE_WINDOW", self.on_close)

    # =========================================================================
    # DYNAMIC PORT POOL
    # =========================================================================
    def _assign_ports(self, recon_port=None, dark_port=None):
        """Keep one free port per project; never reuse the other project's port."""
        if recon_port is not None:
            self.recon_port = int(recon_port)
        if dark_port is not None:
            self.dark_port = int(dark_port)
        if self.recon_port is None:
            self.recon_port = pick_free_port(
                exclude=(self.dark_port,) if self.dark_port else ()
            )
        if self.dark_port is None:
            self.dark_port = pick_free_port(exclude=(self.recon_port,))
        self._refresh_port_labels()

    def _refresh_port_labels(self):
        r, d = self.recon_port, self.dark_port
        self.badge_lbl.config(text=f"PORTS: {r} + {d}")
        self.c1_port_badge.config(text=f"PORT {r}")
        self.c2_port_badge.config(text=f"PORT {d}")
        self.c1_url_lbl.config(text=f"http://127.0.0.1:{r}")
        self.c2_url_lbl.config(text=f"http://127.0.0.1:{d}/darkweb")

    def setup_ui(self):
        # 1. Header Frame
        header = tk.Frame(self, bg="#0d1420", padx=20, pady=14, relief="flat", bd=0)
        header.pack(fill="x")

        title_frame = tk.Frame(header, bg="#0d1420")
        title_frame.pack(fill="x")

        # Logo image
        logo_40_path = os.path.join(WORKSPACE_DIR, "static", "img", "logo_40.png")
        if os.path.exists(logo_40_path):
            try:
                self.logo_img = tk.PhotoImage(file=logo_40_path)
                brand_mark = tk.Label(
                    title_frame,
                    image=self.logo_img,
                    bg="#0d1420"
                )
                brand_mark.pack(side="left", padx=(0, 12))
            except Exception:
                brand_mark = tk.Label(
                    title_frame,
                    text="⚡",
                    font=("Segoe UI Emoji", 18),
                    fg="#00ff88",
                    bg="#0d1420"
                )
                brand_mark.pack(side="left", padx=(0, 10))
        else:
            brand_mark = tk.Label(
                title_frame,
                text="⚡",
                font=("Segoe UI Emoji", 18),
                fg="#00ff88",
                bg="#0d1420"
            )
            brand_mark.pack(side="left", padx=(0, 10))

        title_lbl = tk.Label(
            title_frame,
            text="AEROWINGS CONTROL CENTER",
            font=("Consolas", 15, "bold"),
            fg="#58a6ff",
            bg="#0d1420"
        )
        title_lbl.pack(side="left")

        self.badge_lbl = tk.Label(
            title_frame,
            text="PORTS: AUTO",
            font=("Consolas", 8, "bold"),
            fg="#00ff88",
            bg="#0f291e",
            padx=6,
            pady=2
        )
        self.badge_lbl.pack(side="right")

        sub_lbl = tk.Label(
            header,
            text="منظومة AeroWings السيبرانية: تحكم مستقل في تشغيل أو إيقاف الاستطلاع والدارك ويب",
            font=("Segoe UI", 8),
            fg="#8b9bb4",
            bg="#0d1420"
        )
        sub_lbl.pack(anchor="w", pady=(4, 0))

        # 2. Main Body Container
        body = tk.Frame(self, bg="#070a0f", padx=18, pady=12)
        body.pack(fill="both", expand=True)

        # Quick All-in-One Master Toolbar
        master_bar = tk.Frame(body, bg="#101929", padx=12, pady=10, relief="flat", bd=1)
        master_bar.pack(fill="x", pady=(0, 12))

        m_lbl = tk.Label(
            master_bar,
            text="التحكم السريع بالمشروعين:",
            font=("Segoe UI", 9, "bold"),
            fg="#cbd5e1",
            bg="#101929"
        )
        m_lbl.pack(side="left", padx=(0, 10))

        self.btn_start_both = tk.Button(
            master_bar,
            text="⚡ تشغيل الاثنين معاً",
            font=("Segoe UI", 9, "bold"),
            bg="#059669",
            fg="#ffffff",
            activebackground="#10b981",
            activeforeground="#ffffff",
            relief="flat",
            cursor="hand2",
            padx=12,
            pady=4,
            command=self.start_both
        )
        self.btn_start_both.pack(side="left", padx=4)

        self.btn_stop_both = tk.Button(
            master_bar,
            text="🛑 إيقاف الاثنين",
            font=("Segoe UI", 9, "bold"),
            bg="#991b1b",
            fg="#ffffff",
            activebackground="#dc2626",
            activeforeground="#ffffff",
            relief="flat",
            cursor="hand2",
            padx=12,
            pady=4,
            command=self.stop_both
        )
        self.btn_stop_both.pack(side="left", padx=4)

        # =========================================================================
        # CARD 1: RECONFORGE CORE (PORT 5000)
        # =========================================================================
        self.card1 = tk.Frame(body, bg="#0e1726", padx=14, pady=12, highlightbackground="#1b2e4b", highlightthickness=1)
        self.card1.pack(fill="x", pady=(0, 12))

        # Card 1 Top
        c1_top = tk.Frame(self.card1, bg="#0e1726")
        c1_top.pack(fill="x", pady=(0, 6))

        c1_title = tk.Label(
            c1_top,
            text="🎯 المشروع الأول: AeroWings Core",
            font=("Segoe UI", 11, "bold"),
            fg="#38bdf8",
            bg="#0e1726"
        )
        c1_title.pack(side="left")

        self.c1_port_badge = tk.Label(
            c1_top,
            text="PORT: AUTO",
            font=("Consolas", 9, "bold"),
            fg="#38bdf8",
            bg="#0f2b48",
            padx=6,
            pady=2
        )
        self.c1_port_badge.pack(side="right")

        c1_desc = tk.Label(
            self.card1,
            text="منصة فحص الأهداف، اكتشاف النطاقات الفرعية، خريطة الهجوم (Attack Graph) وتحليل الثغرات الذكي.",
            font=("Segoe UI", 8),
            fg="#94a3b8",
            bg="#0e1726",
            justify="left"
        )
        c1_desc.pack(anchor="w", pady=(0, 8))

        # Card 1 Status Row
        c1_stat_frame = tk.Frame(self.card1, bg="#162238", padx=10, pady=6)
        c1_stat_frame.pack(fill="x", pady=(0, 10))

        self.c1_dot = tk.Label(c1_stat_frame, text="●", font=("Segoe UI", 12), fg="#ef4444", bg="#162238")
        self.c1_dot.pack(side="left", padx=(0, 6))

        self.c1_stat_text = tk.Label(
            c1_stat_frame,
            text="الحالة: متوقف",
            font=("Segoe UI", 9, "bold"),
            fg="#f8fafc",
            bg="#162238"
        )
        self.c1_stat_text.pack(side="left")

        self.c1_url_lbl = tk.Label(
            c1_stat_frame,
            text="http://127.0.0.1:----",
            font=("Consolas", 9),
            fg="#64748b",
            bg="#162238"
        )
        self.c1_url_lbl.pack(side="right")

        # Card 1 Buttons Row
        c1_btns = tk.Frame(self.card1, bg="#0e1726")
        c1_btns.pack(fill="x")

        self.btn_start_c1 = tk.Button(
            c1_btns,
            text="▶  تشغيل المشروع الأول",
            font=("Segoe UI", 9, "bold"),
            bg="#10b981",
            fg="#ffffff",
            activebackground="#059669",
            activeforeground="#ffffff",
            relief="flat",
            cursor="hand2",
            padx=12,
            pady=6,
            command=self.start_recon
        )
        self.btn_start_c1.pack(side="left", expand=True, fill="x", padx=(0, 4))

        self.btn_stop_c1 = tk.Button(
            c1_btns,
            text="■  إيقاف",
            font=("Segoe UI", 9, "bold"),
            bg="#334155",
            fg="#94a3b8",
            activebackground="#ef4444",
            activeforeground="#ffffff",
            relief="flat",
            cursor="hand2",
            padx=10,
            pady=6,
            state="disabled",
            command=self.stop_recon
        )
        self.btn_stop_c1.pack(side="left", padx=4)

        self.btn_open_c1 = tk.Button(
            c1_btns,
            text="🌐 فتح بالمتصفح",
            font=("Segoe UI", 9),
            bg="#1e293b",
            fg="#38bdf8",
            activebackground="#334155",
            activeforeground="#38bdf8",
            relief="flat",
            cursor="hand2",
            padx=12,
            pady=6,
            command=self.open_recon_browser
        )
        self.btn_open_c1.pack(side="right", padx=(4, 0))

        # =========================================================================
        # CARD 2: DARKWEB INTEL (PORT 5001)
        # =========================================================================
        self.card2 = tk.Frame(body, bg="#160e18", padx=14, pady=12, highlightbackground="#3d1e32", highlightthickness=1)
        self.card2.pack(fill="x", pady=(0, 12))

        # Card 2 Top
        c2_top = tk.Frame(self.card2, bg="#160e18")
        c2_top.pack(fill="x", pady=(0, 6))

        c2_title = tk.Label(
            c2_top,
            text="🛑 المشروع الثاني: AeroWings DarkWeb Intel",
            font=("Segoe UI", 11, "bold"),
            fg="#f43f5e",
            bg="#160e18"
        )
        c2_title.pack(side="left")

        self.c2_port_badge = tk.Label(
            c2_top,
            text="PORT: AUTO",
            font=("Consolas", 9, "bold"),
            fg="#f43f5e",
            bg="#38101e",
            padx=6,
            pady=2
        )
        self.c2_port_badge.pack(side="right")

        c2_desc = tk.Label(
            self.card2,
            text="محلل تسريبات سجلات الستيلر، فحص الحسابات المسربة، استخراج محافظ الكريبتو وبيانات أجهزة الضحايا.",
            font=("Segoe UI", 8),
            fg="#b494a5",
            bg="#160e18",
            justify="left"
        )
        c2_desc.pack(anchor="w", pady=(0, 8))

        # Card 2 Status Row
        c2_stat_frame = tk.Frame(self.card2, bg="#261423", padx=10, pady=6)
        c2_stat_frame.pack(fill="x", pady=(0, 10))

        self.c2_dot = tk.Label(c2_stat_frame, text="●", font=("Segoe UI", 12), fg="#ef4444", bg="#261423")
        self.c2_dot.pack(side="left", padx=(0, 6))

        self.c2_stat_text = tk.Label(
            c2_stat_frame,
            text="الحالة: متوقف (غير متاح للتصفح)",
            font=("Segoe UI", 9, "bold"),
            fg="#f8fafc",
            bg="#261423"
        )
        self.c2_stat_text.pack(side="left")

        self.c2_url_lbl = tk.Label(
            c2_stat_frame,
            text="http://127.0.0.1:----/darkweb",
            font=("Consolas", 9),
            fg="#64748b",
            bg="#261423"
        )
        self.c2_url_lbl.pack(side="right")

        # Card 2 Buttons Row
        c2_btns = tk.Frame(self.card2, bg="#160e18")
        c2_btns.pack(fill="x")

        self.btn_start_c2 = tk.Button(
            c2_btns,
            text="▶  تشغيل الدارك ويب",
            font=("Segoe UI", 9, "bold"),
            bg="#e11d48",
            fg="#ffffff",
            activebackground="#be123c",
            activeforeground="#ffffff",
            relief="flat",
            cursor="hand2",
            padx=12,
            pady=6,
            command=self.start_darkweb
        )
        self.btn_start_c2.pack(side="left", expand=True, fill="x", padx=(0, 4))

        self.btn_stop_c2 = tk.Button(
            c2_btns,
            text="■  إيقاف",
            font=("Segoe UI", 9, "bold"),
            bg="#334155",
            fg="#94a3b8",
            activebackground="#ef4444",
            activeforeground="#ffffff",
            relief="flat",
            cursor="hand2",
            padx=10,
            pady=6,
            state="disabled",
            command=self.stop_darkweb
        )
        self.btn_stop_c2.pack(side="left", padx=4)

        self.btn_open_c2 = tk.Button(
            c2_btns,
            text="🌐 فتح بالمتصفح",
            font=("Segoe UI", 9),
            bg="#241221",
            fg="#f43f5e",
            activebackground="#3b1b36",
            activeforeground="#f43f5e",
            relief="flat",
            cursor="hand2",
            padx=12,
            pady=6,
            command=self.open_dark_browser
        )
        self.btn_open_c2.pack(side="right", padx=(4, 0))

        # 3. Footer Options
        footer = tk.Frame(body, bg="#070a0f")
        footer.pack(fill="x", pady=(4, 0))

        self.var_startup = tk.BooleanVar(value=os.path.exists(STARTUP_LNK))
        self.chk_startup = tk.Checkbutton(
            footer,
            text="تشغيل مركز التحكم تلقائياً مع فتح الكمبيوتر (Windows Startup)",
            variable=self.var_startup,
            command=self.toggle_startup,
            font=("Segoe UI", 8),
            fg="#94a3b8",
            bg="#070a0f",
            selectcolor="#1e293b",
            activebackground="#070a0f",
            activeforeground="#f8fafc"
        )
        self.chk_startup.pack(side="left")

        self.poll_hint = tk.Label(
            footer,
            text="فحص فوري كل 1 ثانية ⚡",
            font=("Segoe UI", 8),
            fg="#64748b",
            bg="#070a0f"
        )
        self.poll_hint.pack(side="right")

    # =========================================================================
    # RECONFORGE (PORT 5000) LOGIC
    # =========================================================================
    def start_recon(self):
        self.btn_start_c1.config(state="disabled", text="جارٍ التشغيل...")
        threading.Thread(target=self._start_recon_worker, daemon=True).start()

    def _start_recon_worker(self, port=None):
        self._assign_ports(recon_port=port)
        rp = self.recon_port
        if is_port_in_use(rp):
            self.after(0, lambda: self.btn_start_c1.config(text="▶  تشغيل المشروع الأول"))
            self.after(0, self.open_recon_browser)
            return

        env = os.environ.copy()
        extra_paths = [
            r"D:\workspace\tools",
            r"U:\DEPI\go-bin",
            os.path.join(os.environ.get("USERPROFILE", ""), r"go\bin"),
            os.path.join(WORKSPACE_DIR, ".venv", "Scripts"),
        ]
        env["PATH"] = ";".join(extra_paths) + ";" + env.get("PATH", "")
        env["RECON_PORT"] = str(rp)
        env["RECON_PORT_FIXED"] = str(rp)
        env["DARKWEB_PORT_FIXED"] = str(self.dark_port)
        env["FLASK_DEBUG"] = "0"

        flags = 0x08000000 if sys.platform == "win32" else 0
        cmd = [VENV_PYTHON, os.path.join(WORKSPACE_DIR, "app.py"), str(rp)]

        try:
            self.recon_proc = subprocess.Popen(
                cmd,
                cwd=WORKSPACE_DIR,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags
            )
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("خطأ", f"تعذر تشغيل ReconForge:\n{e}"))
            self.after(0, lambda: self.btn_start_c1.config(state="normal", text="▶  تشغيل المشروع الأول"))
            return

        # Wait for port to open
        ready = False
        for _ in range(25):
            time.sleep(0.2)
            if is_port_in_use(rp):
                ready = True
                break

        self.after(0, lambda: self.btn_start_c1.config(text="▶  تشغيل المشروع الأول"))
        if ready:
            self.after(100, self.open_recon_browser)

    def stop_recon(self):
        self.btn_stop_c1.config(state="disabled", text="جارٍ الإيقاف...")
        threading.Thread(target=self._stop_recon_worker, daemon=True).start()

    def _stop_recon_worker(self):
        if self.recon_proc:
            try:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(self.recon_proc.pid)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass
            self.recon_proc = None
        if self.recon_port:
            kill_port(self.recon_port)
        time.sleep(0.3)
        self.after(0, lambda: self.btn_stop_c1.config(text="■  إيقاف"))

    def open_recon_browser(self):
        if self.recon_port:
            webbrowser.open(f"http://127.0.0.1:{self.recon_port}")

    # =========================================================================
    # DARKWEB INTEL (PORT 5001) LOGIC
    # =========================================================================
    def start_darkweb(self):
        self.btn_start_c2.config(state="disabled", text="جارٍ التشغيل...")
        threading.Thread(target=self._start_darkweb_worker, daemon=True).start()

    def _start_darkweb_worker(self, port=None):
        self._assign_ports(dark_port=port)
        dp = self.dark_port
        if is_port_in_use(dp):
            self.after(0, lambda: self.btn_start_c2.config(text="▶  تشغيل الدارك ويب"))
            self.after(0, self.open_dark_browser)
            return

        env = os.environ.copy()
        env["DARKWEB_PORT"] = str(dp)
        env["RECON_PORT"] = str(dp)
        env["DARKWEB_PORT_FIXED"] = str(dp)
        env["RECON_PORT_FIXED"] = str(self.recon_port)
        env["FLASK_DEBUG"] = "0"

        flags = 0x08000000 if sys.platform == "win32" else 0
        cmd = [VENV_PYTHON, os.path.join(WORKSPACE_DIR, "darkweb_server.py")]

        try:
            self.dark_proc = subprocess.Popen(
                cmd,
                cwd=WORKSPACE_DIR,
                env=env,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                creationflags=flags
            )
        except Exception as e:
            self.after(0, lambda: messagebox.showerror("خطأ", f"تعذر تشغيل DarkWeb Intel:\n{e}"))
            self.after(0, lambda: self.btn_start_c2.config(state="normal", text="▶  تشغيل الدارك ويب"))
            return

        # Wait for port to open
        ready = False
        for _ in range(25):
            time.sleep(0.2)
            if is_port_in_use(dp):
                ready = True
                break

        self.after(0, lambda: self.btn_start_c2.config(text="▶  تشغيل الدارك ويب"))
        if ready:
            self.after(100, self.open_dark_browser)

    def stop_darkweb(self):
        self.btn_stop_c2.config(state="disabled", text="جارٍ الإيقاف...")
        threading.Thread(target=self._stop_darkweb_worker, daemon=True).start()

    def _stop_darkweb_worker(self):
        if self.dark_proc:
            try:
                subprocess.run(["taskkill", "/F", "/T", "/PID", str(self.dark_proc.pid)],
                               stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            except Exception:
                pass
            self.dark_proc = None
        if self.dark_port:
            kill_port(self.dark_port)
        time.sleep(0.3)
        self.after(0, lambda: self.btn_stop_c2.config(text="■  إيقاف"))

    def open_dark_browser(self):
        if self.dark_port:
            webbrowser.open(f"http://127.0.0.1:{self.dark_port}/darkweb")

    # =========================================================================
    # MASTER ALL-IN-ONE CONTROLS
    # =========================================================================
    def start_both(self):
        # Pick both ports up front so the two threads can never race for one.
        rp, dp = pick_two_free_ports()
        self._assign_ports(recon_port=rp, dark_port=dp)
        self.start_recon()
        self.start_darkweb()

    def stop_both(self):
        self.stop_recon()
        self.stop_darkweb()

    # =========================================================================
    # REAL-TIME PORT POLLER
    # =========================================================================
    def poll_ports(self):
        # Check the currently assigned Recon port
        c1_active = bool(self.recon_port) and is_port_in_use(self.recon_port)
        if c1_active:
            self.c1_dot.config(fg="#10b981")
            self.c1_stat_text.config(
                text=f"الحالة: يعمل الآن ✓ (Port {self.recon_port})", fg="#10b981"
            )
            self.c1_url_lbl.config(fg="#38bdf8")
            self.btn_start_c1.config(state="disabled", bg="#1e293b", fg="#64748b")
            self.btn_stop_c1.config(state="normal", bg="#ef4444", fg="#ffffff")
            self.btn_open_c1.config(state="normal")
        else:
            self.c1_dot.config(fg="#ef4444")
            self.c1_stat_text.config(text="الحالة: متوقف (Off)", fg="#f8fafc")
            self.c1_url_lbl.config(fg="#64748b")
            self.btn_start_c1.config(state="normal", bg="#10b981", fg="#ffffff")
            self.btn_stop_c1.config(state="disabled", bg="#334155", fg="#94a3b8")
            self.btn_open_c1.config(state="disabled")

        # Check the currently assigned DarkWeb port
        c2_active = bool(self.dark_port) and is_port_in_use(self.dark_port)
        if c2_active:
            self.c2_dot.config(fg="#10b981")
            self.c2_stat_text.config(
                text=f"الحالة: يعمل الآن ✓ (Port {self.dark_port})", fg="#10b981"
            )
            self.c2_url_lbl.config(fg="#f43f5e")
            self.btn_start_c2.config(state="disabled", bg="#241221", fg="#64748b")
            self.btn_stop_c2.config(state="normal", bg="#ef4444", fg="#ffffff")
            self.btn_open_c2.config(state="normal")
        else:
            self.c2_dot.config(fg="#ef4444")
            self.c2_stat_text.config(text="الحالة: متوقف (غير متاح)", fg="#f8fafc")
            self.c2_url_lbl.config(fg="#64748b")
            self.btn_start_c2.config(state="normal", bg="#e11d48", fg="#ffffff")
            self.btn_stop_c2.config(state="disabled", bg="#334155", fg="#94a3b8")
            self.btn_open_c2.config(state="disabled")

        # Poll again in 1000ms
        self.after(1000, self.poll_ports)

    # =========================================================================
    # SHORTCUT & WINDOWS STARTUP
    # =========================================================================
    def toggle_startup(self):
        enable = self.var_startup.get()
        if enable:
            self.create_shortcut(STARTUP_LNK)
        else:
            if os.path.exists(STARTUP_LNK):
                try:
                    os.remove(STARTUP_LNK)
                except Exception as e:
                    messagebox.showerror("خطأ", f"تعذر حذف اختصار البدء:\n{e}")

    def create_shortcut(self, target_path):
        pythonw = os.path.join(os.path.dirname(VENV_PYTHON), "pythonw.exe")
        if not os.path.exists(pythonw):
            pythonw = os.path.join(sys.prefix, "pythonw.exe")
        
        script = os.path.join(WORKSPACE_DIR, "gui_launcher.pyw")
        
        ico_file = os.path.join(WORKSPACE_DIR, "static", "img", "logo.ico")
        ps_command = f"""
        $WshShell = New-Object -ComObject WScript.Shell;
        $Shortcut = $WshShell.CreateShortcut('{target_path}');
        $Shortcut.TargetPath = '{pythonw}';
        $Shortcut.Arguments = '"{script}"';
        $Shortcut.WorkingDirectory = '{WORKSPACE_DIR}';
        $Shortcut.Description = 'AeroWings Cyber Intelligence Suite';
        $Shortcut.IconLocation = '{ico_file}, 0';
        $Shortcut.Save();
        """
        try:
            subprocess.run(
                ["powershell", "-NoProfile", "-Command", ps_command],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                check=True
            )
        except Exception as e:
            messagebox.showerror("خطأ", f"فشل إنشاء الاختصار:\n{e}")

    def on_close(self):
        self.destroy()

if __name__ == "__main__":
    app = ReconForgeDualLauncher()
    app.mainloop()
