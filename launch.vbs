Set oShell = CreateObject("WScript.Shell")

' Check if port 5000 is listening
Set oExec = oShell.Exec("cmd /c netstat -ano | findstr :5000 | findstr LISTENING")
bRunning = False
Do While Not oExec.StdOut.AtEndOfStream
    sLine = oExec.StdOut.ReadLine()
    If InStr(sLine, ":5000") > 0 Then
        bRunning = True
        Exit Do
    End If
Loop

If Not bRunning Then
    oShell.CurrentDirectory = "D:\workspace\recon"
    oShell.Run "cmd /c ""set PATH=%PATH%;D:\workspace\tools;D:\PROJECTS\bug-hunter-recon\tools;C:\Users\dell\go\bin;C:\Users\dell\.pdtm\go\bin && .venv\Scripts\python.exe app.py""", 0, False
    WScript.Sleep 2500
End If

oShell.Run "http://127.0.0.1:5000"
