' dkly IP Terminal - 无控制台窗口启动
Set fso = CreateObject("Scripting.FileSystemObject")
Set sh = CreateObject("WScript.Shell")
base = fso.GetParentFolderName(WScript.ScriptFullName)
sh.CurrentDirectory = base
sh.Run "pythonw.exe """ & base & "\ip_terminal.py""", 0, False
