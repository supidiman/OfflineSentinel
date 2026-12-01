# Open WebUI password reset (an offline install has no e-mail reset).
# The new password is typed only in this window; it is not shown and never reaches the command line or logs.
# Usage:  .\reset_password.ps1
$ErrorActionPreference = "Stop"
$name = "open-webui"

$list = @'
import sqlite3
c = sqlite3.connect("/app/backend/data/webui.db")
for email, role in c.execute("select a.email, u.role from auth a left join user u on u.id = a.id"):
    print(f"  {email}  ({role})")
'@
Write-Host "Registered accounts:"
$list | docker exec -i $name python -

$email = Read-Host "E-mail of the account to reset"
$p1 = Read-Host "New password" -AsSecureString
$p2 = Read-Host "New password (again)" -AsSecureString
$d1 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p1))
$d2 = [Runtime.InteropServices.Marshal]::PtrToStringBSTR([Runtime.InteropServices.Marshal]::SecureStringToBSTR($p2))
if ($d1 -ne $d2) { Write-Host "Passwords do not match, nothing was changed."; exit 1 }
if ($d1.Length -lt 8) { Write-Host "The password must be at least 8 characters."; exit 1 }

$py = @'
import sys, sqlite3, bcrypt
email = sys.stdin.readline().rstrip("\n")
pw = sys.stdin.readline().rstrip("\n")
h = bcrypt.hashpw(pw.encode(), bcrypt.gensalt()).decode()
c = sqlite3.connect("/app/backend/data/webui.db")
n = c.execute("update auth set password = ? where lower(email) = lower(?)", (h, email)).rowcount
c.commit()
print("Password updated." if n else "No account found with this e-mail.")
'@
$tmp = New-TemporaryFile
try {
    [IO.File]::WriteAllText($tmp, $py, (New-Object Text.UTF8Encoding $false))
    docker cp $tmp "${name}:/tmp/reset_pw.py" | Out-Null
    "$email`n$d1`n" | docker exec -i $name python /tmp/reset_pw.py
    docker exec $name rm -f /tmp/reset_pw.py
} finally {
    Remove-Item $tmp -Force -Confirm:$false
    $d1 = $null; $d2 = $null
}
