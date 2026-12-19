Describe "Panel user snapshot" {
    It "loads the Windows account type before defining the snapshot functions" {
        $helpers = Join-Path (Join-Path (Split-Path $PSScriptRoot -Parent) "lib") "RdpHelpers.ps1"
        $command = @'
$ErrorActionPreference = "Stop"
. '__HELPERS__'
if (-not (Get-Command Get-ManagedUsersSnapshot -ErrorAction Stop)) { throw "Snapshot function missing" }
if (-not (Get-Command Test-IsProtectedAccount -ErrorAction Stop)) { throw "Account guard missing" }
$snapshot = Get-ManagedUsersSnapshot -DataDirectory '__DATA__' -LicenseSeatLimit 50
if ($snapshot.summary.seatLimit -ne 50) { throw "Seat limit missing" }
if ($snapshot.users -isnot [array]) { throw "Users are not an array" }
function Get-AdminMemberSet { return @{} }
function Get-RdpMemberSet { return @{ ana = $true } }
function Read-BanRecords { param($DataDirectory) return @{} }
function Get-RdpSessionsParsed { return @() }
function Get-LocalUser { return [pscustomobject]@{ Name = 'ana'; FullName = 'Ana'; Description = ''; Enabled = $true; SID = [pscustomobject]@{ Value = 'S-1-5-21-1001' }; LastLogon = $null } }
function Test-IsProtectedAccount { param($LocalUser, $AdminSet) return $false }
$snapshot = Get-ManagedUsersSnapshot -DataDirectory '__DATA__' -LicenseSeatLimit 50
if ($snapshot.users.Count -ne 1 -or $snapshot.users[0].userName -ne 'ana' -or $snapshot.summary.seatsUsed -ne 1) { throw "Managed account missing from snapshot" }
if ($snapshot.users[0].sessionCount -ne 0) { throw "Empty session count is invalid" }
function Get-RdpSessionsParsed { return [ordered]@{ userName = 'ana'; state = 'active' } }
$snapshot = Get-ManagedUsersSnapshot -DataDirectory '__DATA__' -LicenseSeatLimit 50
if ($snapshot.users[0].sessionCount -ne 1 -or -not $snapshot.users[0].online) { throw "Active session missing from snapshot" }
'@
        $command = $command.Replace("__HELPERS__", $helpers.Replace("'", "''")).Replace("__DATA__", (Split-Path $PSScriptRoot -Parent).Replace("'", "''"))
        $encoded = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $output = & powershell.exe -NoProfile -NonInteractive -EncodedCommand $encoded 2>&1
        if ($LASTEXITCODE -ne 0) { throw ($output -join [Environment]::NewLine) }
    }
}
