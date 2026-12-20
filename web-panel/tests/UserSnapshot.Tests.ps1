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

Describe "Panel Active Directory accounts" {
    BeforeEach {
        . (Join-Path (Join-Path (Split-Path $PSScriptRoot -Parent) "lib") "RdpHelpers.ps1")
        $script:directoryContext = @{ Enabled = $true; IsDomainController = $true; DomainSid = "S-1-5-21-100"; DomainName = "CONTOSO"; DnsRoot = "contoso.test"; UsersContainer = "CN=Users,DC=contoso,DC=test" }
        $script:lookupName = ""
        $script:directoryUsers = @(
            [pscustomobject]@{ SamAccountName = "ana"; DisplayName = "Ana AD"; Description = ""; Enabled = $true; SID = "S-1-5-21-100-1001"; LastLogonDate = $null; DistinguishedName = "CN=ana"; AdminCount = 0 },
            [pscustomobject]@{ SamAccountName = "nested"; DisplayName = "Nested"; Description = ""; Enabled = $true; SID = "S-1-5-21-100-1002"; LastLogonDate = $null; DistinguishedName = "CN=nested"; AdminCount = 0 },
            [pscustomobject]@{ SamAccountName = "noaccess"; DisplayName = "No access"; Description = ""; Enabled = $true; SID = "S-1-5-21-100-1003"; LastLogonDate = $null; DistinguishedName = "CN=noaccess"; AdminCount = 0 },
            [pscustomobject]@{ SamAccountName = "disabled"; DisplayName = "Disabled"; Description = ""; Enabled = $false; SID = "S-1-5-21-100-1004"; LastLogonDate = $null; DistinguishedName = "CN=disabled"; AdminCount = 0 },
            [pscustomobject]@{ SamAccountName = "krbtgt"; DisplayName = "krbtgt"; Description = ""; Enabled = $false; SID = "S-1-5-21-100-502"; LastLogonDate = $null; DistinguishedName = "CN=krbtgt"; AdminCount = 0 },
            [pscustomobject]@{ SamAccountName = "admin"; DisplayName = "Admin"; Description = ""; Enabled = $true; SID = "S-1-5-21-100-1100"; LastLogonDate = $null; DistinguishedName = "CN=admin"; AdminCount = 1 }
        )
        $script:rdpMembers = @([pscustomobject]@{ SamAccountName = "ana"; SID = "S-1-5-21-100-1001" }, [pscustomobject]@{ SamAccountName = "nested"; SID = "S-1-5-21-100-1002" })
        $script:directMembers = @($script:rdpMembers[0])
        $script:adminMembers = @()
        $script:changes = @()
        function Get-PanelDirectoryContext { return $script:directoryContext }
        function Get-AdminMemberSet { return @{} }
        function Get-RdpMemberSet { return @{} }
        Mock Add-LocalGroupMember { $script:changes += "local-add:$Member" }
        Mock Remove-LocalGroupMember { $script:changes += "local-remove:$Member" }
        function Read-BanRecords { param($DataDirectory) return @{} }
        function Get-RdpSessionsParsed { return @() }
        function Get-ADUser {
            param($Filter, $Properties, $ErrorAction)
            if ($Filter -is [string]) { return $script:directoryUsers }
            return @($script:directoryUsers | Where-Object { $_.SamAccountName -eq $script:lookupName })
        }
        function Get-ADGroupMember {
            param($Identity, [switch]$Recursive, $ErrorAction)
            if ($Identity -like "*-512") { return $script:adminMembers }
            if ($Recursive) { return $script:rdpMembers }
            return $script:directMembers
        }
        function Add-ADGroupMember { param($Identity, $Members, $ErrorAction) $script:changes += "add:$Identity=$Members" }
        function Remove-ADGroupMember { param($Identity, $Members, [switch]$Confirm, $ErrorAction) $script:changes += "remove:$Identity=$Members" }
        function Enable-ADAccount { param($Identity, $ErrorAction) $script:changes += "enable:$Identity" }
        function Disable-ADAccount { param($Identity, $ErrorAction) $script:changes += "disable:$Identity" }
        function New-ADUser {
            param($Name, $SamAccountName, $UserPrincipalName, $DisplayName, $Description, $AccountPassword, [switch]$Enabled, $Path, [switch]$PassThru, $ErrorAction)
            $script:changes += "new:$Name=$Path"
            return $null
        }
    }

    It "marks directory RDP members active, hides protected accounts and keeps actual nonmembers revoked" {
        $snapshot = Get-ManagedUsersSnapshot -DataDirectory $TestDrive -LicenseSeatLimit 50

        $snapshot.summary.seatsUsed | Should Be 2
        $snapshot.summary.seatsFree | Should Be 48
        $snapshot.summary.revokedCount | Should Be 1
        $snapshot.summary.bannedCount | Should Be 1
        ($snapshot.users.userName -join ",") | Should Be "ana,disabled,nested,noaccess"
        ($snapshot.users | Where-Object { $_.userName -eq "ana" }).status | Should Be "active"
        ($snapshot.users | Where-Object { $_.userName -eq "ana" }).directory | Should Be $true
        ($snapshot.users | Where-Object { $_.userName -eq "nested" }).status | Should Be "active"
        ($snapshot.users | Where-Object { $_.userName -eq "noaccess" }).status | Should Be "revoked"
        ($snapshot.users | Where-Object { $_.userName -eq "disabled" }).status | Should Be "banned"
    }

    It "protects members of Domain Admins, adminCount accounts and krbtgt" {
        $script:adminMembers = @([pscustomobject]@{ SamAccountName = "noaccess"; SID = "S-1-5-21-100-1003" })

        $snapshot = Get-ManagedUsersSnapshot -DataDirectory $TestDrive

        ($snapshot.users.userName -join ",") | Should Be "ana,disabled,nested"
    }

    It "uses a custom RDP group and grants and revokes AD access without touching local accounts" {
        $script:lookupName = "noaccess"
        $account = Get-PanelAccount -Name "noaccess"
        Set-PanelRdpAccess -Account $account -Grant $true -DirectoryRdpGroup "RDP-Usuarios"
        $script:changes[0] | Should Be "add:RDP-Usuarios=CN=noaccess"
        $script:changes[1] | Should Be "local-add:CONTOSO\noaccess"

        $script:lookupName = "ana"
        $account = Get-PanelAccount -Name "ana"
        Set-PanelRdpAccess -Account $account -Grant $false -DirectoryRdpGroup "RDP-Usuarios"
        $script:changes[2] | Should Be "remove:RDP-Usuarios=CN=ana"
    }

    It "refuses to report a revoke when access is inherited from another group" {
        $script:lookupName = "nested"
        $account = Get-PanelAccount -Name "nested"

        { Set-PanelRdpAccess -Account $account -Grant $false } | Should Throw "mediante otro grupo"
        $script:changes.Count | Should Be 0
    }

    It "enables and disables directory accounts and creates them in the domain users container" {
        $script:lookupName = "ana"
        $account = Get-PanelAccount -Name "ana"
        Set-PanelAccountEnabled -Account $account -Enabled $false
        Set-PanelAccountEnabled -Account $account -Enabled $true
        $script:changes -join "," | Should Be "disable:CN=ana,enable:CN=ana"

        $created = New-PanelAccount -Name "ana" -FullName "Ana" -Description "" -Password (ConvertTo-SecureString "password" -AsPlainText -Force)
        $created.Directory | Should Be $true
        $script:changes[-1] | Should Be "new:ana=CN=Users,DC=contoso,DC=test"
    }
}
