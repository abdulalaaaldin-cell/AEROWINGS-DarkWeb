$WshShell = New-Object -ComObject WScript.Shell
$DesktopPath = [Environment]::GetFolderPath('Desktop')
$StartupPath = [Environment]::GetFolderPath('Startup')
$IconPath = "D:\workspace\recon\static\img\logo.ico"

# 1. Desktop Shortcut: AeroWings.lnk
$Shortcut = $WshShell.CreateShortcut("$DesktopPath\AeroWings.lnk")
$Shortcut.TargetPath = "D:\workspace\recon\.venv\Scripts\pythonw.exe"
$Shortcut.Arguments = "`"D:\workspace\recon\gui_launcher.pyw`""
$Shortcut.WorkingDirectory = "D:\workspace\recon"
$Shortcut.Description = "AeroWings Cyber Intelligence Suite"
$Shortcut.IconLocation = "$IconPath, 0"
$Shortcut.Save()

# 2. Desktop Shortcut: Recon.lnk (updated to AeroWings with new icon)
$OldShortcut = $WshShell.CreateShortcut("$DesktopPath\Recon.lnk")
$OldShortcut.TargetPath = "D:\workspace\recon\.venv\Scripts\pythonw.exe"
$OldShortcut.Arguments = "`"D:\workspace\recon\gui_launcher.pyw`""
$OldShortcut.WorkingDirectory = "D:\workspace\recon"
$OldShortcut.Description = "AeroWings Cyber Intelligence Suite"
$OldShortcut.IconLocation = "$IconPath, 0"
$OldShortcut.Save()

# 3. Startup Shortcut
$StartLnk = $WshShell.CreateShortcut("$StartupPath\AeroWings.lnk")
$StartLnk.TargetPath = "D:\workspace\recon\.venv\Scripts\pythonw.exe"
$StartLnk.Arguments = "`"D:\workspace\recon\gui_launcher.pyw`""
$StartLnk.WorkingDirectory = "D:\workspace\recon"
$StartLnk.Description = "AeroWings Cyber Intelligence Suite"
$StartLnk.IconLocation = "$IconPath, 0"
$StartLnk.Save()

Write-Output "Shortcuts created on Desktop and in Startup folder with AeroWings logo icon!"
