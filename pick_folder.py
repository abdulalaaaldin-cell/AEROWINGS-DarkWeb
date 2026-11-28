import os, sys, subprocess

def ask_folder():
    # 1. PowerShell Windows.Forms with TopMost Form owner (Guaranteed to pop up in foreground)
    try:
        ps_code = (
            "[System.Reflection.Assembly]::LoadWithPartialName('System.Windows.Forms') | Out-Null; "
            "$f = New-Object System.Windows.Forms.FolderBrowserDialog; "
            "$f.Description = 'اختر مجلد التسريبات (Select Leak Folder)'; "
            "$f.ShowNewFolderButton = $true; "
            "$form = New-Object System.Windows.Forms.Form; "
            "$form.TopMost = $true; "
            "$form.Opacity = 0; "
            "$form.Show(); "
            "$res = $f.ShowDialog($form); "
            "$form.Close(); "
            "if ($res -eq [System.Windows.Forms.DialogResult]::OK) { Write-Output $f.SelectedPath }"
        )
        p = subprocess.run(
            ["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", ps_code],
            capture_output=True,
            text=True,
            timeout=180
        )
        lines = [l.strip() for l in p.stdout.splitlines() if l.strip()]
        if lines:
            return lines[-1]
    except Exception as e:
        pass

    # 2. Tkinter fallback
    try:
        import tkinter as tk
        from tkinter import filedialog
        root = tk.Tk()
        root.withdraw()
        root.attributes('-topmost', True)
        root.focus_force()
        folder = filedialog.askdirectory(title="اختر مجلد التسريبات (Select Leak Folder)")
        root.destroy()
        return folder or ""
    except Exception:
        return ""

if __name__ == "__main__":
    folder = ask_folder()
    print(folder or "")
