# Synthetic example for review only. Do not execute.
#requires -RunAsAdministrator
Invoke-WebRequest -Uri 'https://updates.example.invalid/demo.msi' -OutFile 'C:\Temp\demo.msi'
Start-Process -FilePath 'C:\Temp\demo.msi'
New-Item -Path 'C:\DemoApp' -ItemType Directory
Set-ItemProperty -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run' -Name Demo -Value 'C:\DemoApp\demo.exe'
