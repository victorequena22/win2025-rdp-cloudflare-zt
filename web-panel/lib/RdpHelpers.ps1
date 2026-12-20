<#
    Funciones compartidas para el panel web de gestión RDP (PowerShell + Pode).
    REGLA PRINCIPAL: Toda operación mutante bloquea estrictamente cualquier cuenta
    administradora (SID S-1-5-32-544), cuentas integradas (RID -500/-501/-503/-504)
    y cuentas del sistema. Solo gestiona acceso al grupo RDP (SID S-1-5-32-555).
#>

using module Microsoft.PowerShell.LocalAccounts

Set-StrictMode -Version Latest

function Set-PanelSessionCookieSameSite {
    param([object]$Headers)

    if ($Headers.PSObject.Methods.Name -contains "GetValues") {
        $cookies = @($Headers.GetValues("Set-Cookie") | Where-Object { $null -ne $_ })
    } else {
        $cookies = @($Headers.Get("Set-Cookie") | Where-Object { $null -ne $_ })
    }
    if ($cookies.Count -eq 0) { return }

    $updated = @()
    $changed = $false
    foreach ($cookie in $cookies) {
        if ($cookie -match '^pode\.sid=') {
            if ($cookie -match '(?i);\s*SameSite\s*=') {
                $replacement = $cookie -replace '(?i)(;\s*SameSite\s*=\s*)[^;]+', '${1}Strict'
            } else {
                $replacement = "$cookie; SameSite=Strict"
            }
            if ($replacement -cne $cookie) { $changed = $true }
            $cookie = $replacement
        }
        $updated += $cookie
    }

    if ($changed) {
        $Headers.Remove("Set-Cookie")
        foreach ($cookie in $updated) { $Headers.Add("Set-Cookie", $cookie) }
    }
}

function ConvertTo-FixedTimeEqual {
    param(
        [byte[]]$A,
        [byte[]]$B
    )
    if ($null -eq $A -or $null -eq $B -or $A.Length -ne $B.Length) {
        return $false
    }
    [int]$diff = 0
    for ($i = 0; $i -lt $A.Length; $i++) {
        $diff = $diff -bor ($A[$i] -bxor $B[$i])
    }
    return ($diff -eq 0)
}

function Test-OperatorPassword {
    param(
        [string]$Password,
        [string]$SaltBase64,
        [string]$ExpectedHashBase64,
        [int]$Iterations = 100000
    )
    if ([string]::IsNullOrEmpty($Password)) { return $false }
    try {
        $salt = [Convert]::FromBase64String($SaltBase64)
        $expected = [Convert]::FromBase64String($ExpectedHashBase64)
        $pbkdf2 = New-Object System.Security.Cryptography.Rfc2898DeriveBytes(
            $Password,
            $salt,
            $Iterations,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256
        )
        try {
            $actual = $pbkdf2.GetBytes($expected.Length)
        } finally {
            $pbkdf2.Dispose()
        }
        return (ConvertTo-FixedTimeEqual -A $actual -B $expected)
    } catch {
        return $false
    }
}

function New-OperatorPasswordHash {
    param(
        [System.Security.SecureString]$Password,
        [int]$Iterations = 100000
    )
    $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
    $salt = New-Object byte[] 32
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try {
        $rng.GetBytes($salt)
        $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
        $pbkdf2 = New-Object System.Security.Cryptography.Rfc2898DeriveBytes(
            $plain,
            $salt,
            $Iterations,
            [System.Security.Cryptography.HashAlgorithmName]::SHA256
        )
        try {
            $hash = $pbkdf2.GetBytes(32)
        } finally {
            $pbkdf2.Dispose()
        }
    } finally {
        $rng.Dispose()
        [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr)
        $plain = $null
    }
    return @{
        Salt       = [Convert]::ToBase64String($salt)
        Hash       = [Convert]::ToBase64String($hash)
        Iterations = $Iterations
    }
}

function Resolve-LocalGroupNameBySid {
    param([string]$GroupSid)
    $sidObj = New-Object System.Security.Principal.SecurityIdentifier($GroupSid)
    return $sidObj.Translate([System.Security.Principal.NTAccount]).Value.Split("\")[-1]
}

function Test-ValidRdpUserName {
    param([string]$UserName)
    if ([string]::IsNullOrWhiteSpace($UserName)) { return $false }
    return ($UserName -match '^[a-zA-Z0-9._-]{1,20}$')
}

function Get-PanelDirectoryContext {
    $computer = Get-CimInstance -ClassName Win32_ComputerSystem -ErrorAction Stop
    $enabled = $computer.PartOfDomain -or $computer.DomainRole -in @(4, 5)
    if (-not $enabled) { return @{ Enabled = $false; IsDomainController = $false } }
    if (-not (Get-Module -Name ActiveDirectory)) {
        if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
            throw "El módulo ActiveDirectory no está instalado. En Windows Server instala RSAT-AD-PowerShell (Install-WindowsFeature RSAT-AD-PowerShell)."
        }
        Import-Module -Name ActiveDirectory -ErrorAction Stop
    }
    $domain = Get-ADDomain -Current LocalComputer -ErrorAction Stop
    return @{
        Enabled = $true
        IsDomainController = $computer.DomainRole -in @(4, 5)
        DomainSid = [string]$domain.DomainSID
        DomainName = [string]$domain.NetBIOSName
        DnsRoot = [string]$domain.DNSRoot
        UsersContainer = [string]$domain.UsersContainer
    }
}

function ConvertTo-PanelAccount {
    param([object]$Account, [bool]$Directory)
    if ($null -eq $Account) { return $null }
    if ($Directory) {
        return [pscustomobject]@{
            Name = [string]$Account.SamAccountName
            FullName = [string]$Account.DisplayName
            Description = [string]$Account.Description
            Enabled = [bool]$Account.Enabled
            SID = $Account.SID
            LastLogon = $Account.LastLogonDate
            Identity = [string]$Account.DistinguishedName
            Directory = $true
            Protected = [int]$Account.AdminCount -eq 1
        }
    }
    return [pscustomobject]@{
        Name = $Account.Name
        FullName = $Account.FullName
        Description = $Account.Description
        Enabled = $Account.Enabled
        SID = $Account.SID
        LastLogon = $Account.LastLogon
        Identity = $Account.Name
        Directory = $false
        Protected = $false
    }
}

function Get-PanelAccount {
    param([string]$Name)
    if ([string]::IsNullOrWhiteSpace($Name)) { return $null }
    $context = Get-PanelDirectoryContext
    if ($context.Enabled) {
        $Name = $Name.Split("\")[-1]
        $accounts = @(Get-ADUser -Filter { SamAccountName -eq $Name } -Properties DisplayName,Description,LastLogonDate,AdminCount -ErrorAction Stop)
        if ($accounts.Count -gt 1) { throw "Se encontraron varias cuentas de Active Directory con el nombre '$Name'." }
        if ($accounts.Count -eq 0) { return $null }
        return ConvertTo-PanelAccount -Account $accounts[0] -Directory $true
    }
    return ConvertTo-PanelAccount -Account (Get-LocalUser -Name $Name -ErrorAction SilentlyContinue) -Directory $false
}

function Get-PanelAccounts {
    $context = Get-PanelDirectoryContext
    if ($context.Enabled) {
        $accounts = @(Get-ADUser -Filter * -Properties DisplayName,Description,LastLogonDate,AdminCount -ErrorAction Stop | Sort-Object -Property SamAccountName)
        return @($accounts | ForEach-Object { ConvertTo-PanelAccount -Account $_ -Directory $true })
    }
    $accounts = @(Get-LocalUser -ErrorAction Stop | Sort-Object -Property Name)
    return @($accounts | ForEach-Object { ConvertTo-PanelAccount -Account $_ -Directory $false })
}

function Get-PanelGroupMemberSet {
    param([string]$Identity)
    $set = @{}
    $members = @(Get-ADGroupMember -Identity $Identity -Recursive -ErrorAction Stop)
    foreach ($member in $members) {
        if ($member.SID) { $set[[string]$member.SID] = $true }
        $name = if ($member.SamAccountName) { [string]$member.SamAccountName } else { [string]$member.Name }
        if (-not [string]::IsNullOrWhiteSpace($name)) { $set[$name.Split("\")[-1].ToLowerInvariant()] = $true }
    }
    return $set
}

function Get-PanelAdminMemberSet {
    $set = Get-AdminMemberSet
    $context = Get-PanelDirectoryContext
    if ($context.Enabled) {
        $group = "$($context.DomainSid)-512"
        foreach ($entry in (Get-PanelGroupMemberSet -Identity $group).GetEnumerator()) { $set[$entry.Key] = $true }
    }
    return $set
}

function Get-PanelRdpGroup {
    param([string]$DirectoryRdpGroup)
    if (-not [string]::IsNullOrWhiteSpace($DirectoryRdpGroup)) { return $DirectoryRdpGroup }
    return "S-1-5-32-555"
}

function Get-PanelRdpMemberSet {
    param([string]$DirectoryRdpGroup)
    $set = Get-RdpMemberSet
    $context = Get-PanelDirectoryContext
    if ($context.Enabled) {
        $group = Get-PanelRdpGroup -DirectoryRdpGroup $DirectoryRdpGroup
        foreach ($entry in (Get-PanelGroupMemberSet -Identity $group).GetEnumerator()) { $set[$entry.Key] = $true }
    }
    return $set
}

function Test-PanelRdpMember {
    param([object]$Account, [hashtable]$Members)
    return $Members.ContainsKey([string]$Account.SID) -or $Members.ContainsKey($Account.Name.ToLowerInvariant())
}

function Set-PanelRdpAccess {
    param([object]$Account, [bool]$Grant, [string]$DirectoryRdpGroup)
    if ($Account.Directory) {
        $group = Get-PanelRdpGroup -DirectoryRdpGroup $DirectoryRdpGroup
        $recursive = Get-PanelGroupMemberSet -Identity $group
        $direct = @(Get-ADGroupMember -Identity $group -ErrorAction Stop | Where-Object { [string]$_.SID -eq [string]$Account.SID })
        if ($Grant) {
            if (-not (Test-PanelRdpMember -Account $Account -Members $recursive)) {
                Add-ADGroupMember -Identity $group -Members $Account.Identity -ErrorAction Stop
            }
        } elseif ($direct.Count -gt 0) {
            Remove-ADGroupMember -Identity $group -Members $Account.Identity -Confirm:$false -ErrorAction Stop
        } elseif (Test-PanelRdpMember -Account $Account -Members $recursive) {
            throw "El usuario pertenece al grupo RDP mediante otro grupo. Revoca la pertenencia en ese grupo antes de darlo de baja."
        }
        $context = Get-PanelDirectoryContext
        if ($context.IsDomainController -and $group -eq "S-1-5-32-555") { return }
        $local = Get-RdpMemberSet
        $name = if ($context.DomainName) { "$($context.DomainName)\$($Account.Name)" } else { $Account.Name }
        $localGroup = Resolve-LocalGroupNameBySid -GroupSid "S-1-5-32-555"
        if ($Grant -and -not (Test-PanelRdpMember -Account $Account -Members $local)) {
            Add-LocalGroupMember -Group $localGroup -Member $name -ErrorAction Stop
        } elseif (-not $Grant -and (Test-PanelRdpMember -Account $Account -Members $local)) {
            Remove-LocalGroupMember -Group $localGroup -Member $name -ErrorAction Stop
        }
        return
    }
    $group = Resolve-LocalGroupNameBySid -GroupSid "S-1-5-32-555"
    $members = Get-RdpMemberSet
    if ($Grant -and -not (Test-PanelRdpMember -Account $Account -Members $members)) {
        Add-LocalGroupMember -Group $group -Member $Account.Name -ErrorAction Stop
    } elseif (-not $Grant -and (Test-PanelRdpMember -Account $Account -Members $members)) {
        Remove-LocalGroupMember -Group $group -Member $Account.Name -ErrorAction Stop
    }
}

function Set-PanelAccountEnabled {
    param([object]$Account, [bool]$Enabled)
    if ($Account.Directory) {
        if ($Enabled) { Enable-ADAccount -Identity $Account.Identity -ErrorAction Stop }
        else { Disable-ADAccount -Identity $Account.Identity -ErrorAction Stop }
    } elseif ($Enabled) { Enable-LocalUser -Name $Account.Name -ErrorAction Stop }
    else { Disable-LocalUser -Name $Account.Name -ErrorAction Stop }
}

function New-PanelAccount {
    param([string]$Name, [string]$FullName, [string]$Description, [System.Security.SecureString]$Password)
    $context = Get-PanelDirectoryContext
    if ($context.Enabled) {
        $account = New-ADUser -Name $Name -SamAccountName $Name -UserPrincipalName "$Name@$($context.DnsRoot)" `
            -DisplayName $FullName -Description $Description -AccountPassword $Password -Enabled $true `
            -Path $context.UsersContainer -PassThru -ErrorAction Stop
        $resolved = Get-PanelAccount -Name $Name
        if ($resolved) { return $resolved }
        if ($null -eq $account -or $null -eq $account.SID) { throw "No se pudo recuperar la cuenta de Active Directory recién creada '$Name'." }
        return ConvertTo-PanelAccount -Account ([pscustomobject]@{
            SamAccountName = $Name; DisplayName = $FullName; Description = $Description; Enabled = $true;
            SID = $account.SID; LastLogonDate = $null; DistinguishedName = $account.DistinguishedName; AdminCount = 0
        }) -Directory $true
    }
    New-LocalUser -Name $Name -Password $Password -FullName $FullName -Description $Description -ErrorAction Stop | Out-Null
    $account = Get-PanelAccount -Name $Name
    if (-not $account) { throw "No se pudo recuperar la cuenta local recién creada '$Name'." }
    return $account
}

function Remove-PanelAccount {
    param([object]$Account)
    if ($Account.Directory) { Remove-ADUser -Identity $Account.Identity -Confirm:$false -ErrorAction Stop }
    else { Remove-LocalUser -Name $Account.Name -ErrorAction Stop }
}

function Get-AdminMemberSet {
    $adminGroup = Resolve-LocalGroupNameBySid -GroupSid "S-1-5-32-544"
    $adminSet = @{}
    $members = @(Get-LocalGroupMember -Group $adminGroup -ErrorAction SilentlyContinue)
    foreach ($m in $members) {
        $shortName = $m.Name.Split("\")[-1].ToLowerInvariant()
        $adminSet[$shortName] = $true
        if ($null -ne $m.SID) {
            $adminSet[$m.SID.Value] = $true
        }
    }
    return $adminSet
}

function Get-RdpMemberSet {
    $rdpGroup = Resolve-LocalGroupNameBySid -GroupSid "S-1-5-32-555"
    $rdpSet = @{}
    $members = @(Get-LocalGroupMember -Group $rdpGroup -ErrorAction SilentlyContinue)
    foreach ($m in $members) {
        $shortName = $m.Name.Split("\")[-1].ToLowerInvariant()
        $rdpSet[$shortName] = $true
        if ($null -ne $m.SID) {
            $rdpSet[$m.SID.Value] = $true
        }
    }
    return $rdpSet
}

function Test-IsProtectedAccount {
    param(
        [object]$LocalUser,
        [hashtable]$AdminSet = $null
    )
    if ($null -eq $LocalUser) { return $true }
    $sidStr = [string]$LocalUser.SID

    # Cuentas integradas protegidas (incluye krbtgt en Active Directory).
    if ($sidStr -match '-(500|501|502|503|504)$' -or ($LocalUser.PSObject.Properties["Protected"] -and $LocalUser.Protected)) {
        return $true
    }

    if ($null -eq $AdminSet) {
        $AdminSet = Get-PanelAdminMemberSet
    }

    if ($AdminSet.ContainsKey($sidStr) -or $AdminSet.ContainsKey($LocalUser.Name.ToLowerInvariant())) {
        return $true
    }

    return $false
}

function Write-PanelAuditLog {
    param(
        [string]$DataDirectory,
        [string]$Actor,
        [string]$Action,
        [string]$Target = "",
        [string]$Result = "ok",
        [string]$Detail = ""
    )
    if (-not (Test-Path -Path $DataDirectory)) {
        New-Item -ItemType Directory -Path $DataDirectory -Force | Out-Null
    }
    $entry = [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString("o")
        actor     = $Actor
        action    = $Action
        target    = $Target
        result    = $Result
        detail    = $Detail
    }
    $logPath = Join-Path -Path $DataDirectory -ChildPath "audit.jsonl"
    ($entry | ConvertTo-Json -Compress) | Add-Content -Path $logPath -Encoding UTF8
}

function Read-BanRecords {
    param([string]$DataDirectory)
    $banPath = Join-Path -Path $DataDirectory -ChildPath "bans.json"
    if (-not (Test-Path -Path $banPath)) {
        return @{}
    }
    $raw = Get-Content -Path $banPath -Raw -Encoding UTF8
    if ([string]::IsNullOrWhiteSpace($raw)) {
        return @{}
    }
    $parsed = $raw | ConvertFrom-Json
    $map = @{}
    if ($null -ne $parsed) {
        foreach ($prop in $parsed.PSObject.Properties) {
            $map[$prop.Name.ToLowerInvariant()] = @{
                userName  = $prop.Value.userName
                reason    = $prop.Value.reason
                bannedAt  = $prop.Value.bannedAt
                expiresAt = $prop.Value.expiresAt
                bannedBy  = $prop.Value.bannedBy
            }
        }
    }
    return $map
}

function Save-BanRecords {
    param(
        [string]$DataDirectory,
        [hashtable]$Bans
    )
    if (-not (Test-Path -Path $DataDirectory)) {
        New-Item -ItemType Directory -Path $DataDirectory -Force | Out-Null
    }
    $banPath = Join-Path -Path $DataDirectory -ChildPath "bans.json"
    $json = $Bans | ConvertTo-Json -Depth 5
    Set-Content -Path $banPath -Value $json -Encoding UTF8
}

function Get-RdpSessionsParsed {
    <#
        Parsea la salida de `quser` de forma segura en Windows Server en español o inglés.
    #>
    $sessions = @()
    try {
        $rawLines = @(& quser.exe 2>$null)
    } catch {
        return $sessions
    }
    if ($rawLines.Count -le 1) {
        return $sessions
    }

    for ($i = 1; $i -lt $rawLines.Count; $i++) {
        $line = $rawLines[$i].Trim()
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        # Eliminar marcador '>' de sesión actual
        $line = $line -replace '^>', ''
        $line = $line.Trim()

        # Formato típico cuando hay SESSIONNAME:
        # usuario  rdp-tcp#12  3  Active/Activo  1:05  18/12/2026 22:10
        # Formato típico cuando está desconectado (sin SESSIONNAME):
        # usuario              3  Disc/Desc      1:05  18/12/2026 22:10
        if ($line -match '^(\S+)\s+(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+)$') {
            $userName = $Matches[1]
            $sessionName = $Matches[2]
            $sessionId = [int]$Matches[3]
            $rawState = $Matches[4]
            $idleTime = $Matches[5]
            $logonTime = $Matches[6].Trim()
        } elseif ($line -match '^(\S+)\s+(\d+)\s+(\S+)\s+(\S+)\s+(.+)$') {
            $userName = $Matches[1]
            $sessionName = ""
            $sessionId = [int]$Matches[2]
            $rawState = $Matches[3]
            $idleTime = $Matches[4]
            $logonTime = $Matches[5].Trim()
        } else {
            continue
        }

        $stateNormalized = if ($rawState -match '^(Active|Activo)$') {
            "active"
        } elseif ($rawState -match '^(Disc|Desc|Disconnected|Desconectado)') {
            "disconnected"
        } else {
            $rawState.ToLowerInvariant()
        }

        # Ignorar sesión de consola local si no es RDP ni desconectada relevante
        $sessions += [ordered]@{
            userName    = $userName
            sessionName = $sessionName
            sessionId   = $sessionId
            state       = $stateNormalized
            rawState    = $rawState
            idleTime    = $idleTime
            logonTime   = $logonTime
        }
    }

    return $sessions
}

function Invoke-UserSessionLogoff {
    param([string]$UserName)
    $targetLower = $UserName.ToLowerInvariant()
    $closed = @()
    $sessions = @(Get-RdpSessionsParsed)
    foreach ($s in $sessions) {
        if ($s.userName.ToLowerInvariant() -eq $targetLower) {
            & logoff.exe $s.sessionId 2>$null | Out-Null
            $closed += $s.sessionId
        }
    }
    return $closed
}

function Get-ManagedUsersSnapshot {
    param(
        [string]$DataDirectory,
        [int]$LicenseSeatLimit = 50,
        [string]$DirectoryRdpGroup
    )
    $adminSet = Get-PanelAdminMemberSet
    $rdpSet = Get-PanelRdpMemberSet -DirectoryRdpGroup $DirectoryRdpGroup
    $bans = Read-BanRecords -DataDirectory $DataDirectory
    $sessions = @(Get-RdpSessionsParsed)

    $sessionByUser = @{}
    foreach ($s in $sessions) {
        $key = $s.userName.ToLowerInvariant()
        if (-not $sessionByUser.ContainsKey($key)) {
            $sessionByUser[$key] = @()
        }
        $sessionByUser[$key] += $s
    }

    $localUsers = @(Get-PanelAccounts)
    $users = @()
    $countActiveSeat = 0
    $countBanned = 0
    $countRevoked = 0

    foreach ($lu in $localUsers) {
        if (Test-IsProtectedAccount -LocalUser $lu -AdminSet $adminSet) {
            continue
        }

        $key = $lu.Name.ToLowerInvariant()
        $hasRdp = Test-PanelRdpMember -Account $lu -Members $rdpSet
        $banInfo = if ($bans.ContainsKey($key)) { $bans[$key] } else { $null }
        $isBanned = ($null -ne $banInfo) -or (-not $lu.Enabled)

        $status = if ($isBanned) {
            "banned"
        } elseif ($hasRdp) {
            "active"
        } else {
            "revoked"
        }

        if ($status -eq "active") { $countActiveSeat++ }
        elseif ($status -eq "banned") { $countBanned++ }
        else { $countRevoked++ }

        $userSessions = @(if ($sessionByUser.ContainsKey($key)) { $sessionByUser[$key] })
        $isOnline = $false
        foreach ($us in $userSessions) {
            if ($us.state -eq "active") { $isOnline = $true; break }
        }

        $users += [ordered]@{
            userName        = $lu.Name
            fullName        = $lu.FullName
            description     = $lu.Description
            enabled         = $lu.Enabled
            directory       = $lu.Directory
            hasRdpAccess    = $hasRdp
            status          = $status
            online          = $isOnline
            sessionCount    = $userSessions.Count
            lastLogon       = if ($lu.LastLogon) { $lu.LastLogon.ToUniversalTime().ToString("o") } else { $null }
            banReason       = if ($banInfo) { $banInfo.reason } else { $null }
            banExpiresAt    = if ($banInfo) { $banInfo.expiresAt } else { $null }
            bannedAt        = if ($banInfo) { $banInfo.bannedAt } else { $null }
        }
    }

    return [ordered]@{
        users = $users
        summary = [ordered]@{
            seatLimit    = $LicenseSeatLimit
            seatsUsed    = $countActiveSeat
            seatsFree    = [Math]::Max(0, $LicenseSeatLimit - $countActiveSeat)
            bannedCount  = $countBanned
            revokedCount = $countRevoked
            totalManaged = $users.Count
        }
    }
}

function Invoke-ExpiredBanCleanup {
    param([string]$DataDirectory)
    $bans = Read-BanRecords -DataDirectory $DataDirectory
    if ($bans.Count -eq 0) { return 0 }

    $now = (Get-Date).ToUniversalTime()
    $adminSet = Get-PanelAdminMemberSet
    $toRemove = @()

    foreach ($entry in $bans.GetEnumerator()) {
        $exp = $entry.Value.expiresAt
        if ([string]::IsNullOrWhiteSpace($exp)) { continue }

        $expDate = [DateTime]::MinValue
        if ([DateTime]::TryParse($exp, [ref]$expDate)) {
            if ($expDate.ToUniversalTime() -le $now) {
                $lu = Get-PanelAccount -Name $entry.Value.userName
                if ($lu -and -not (Test-IsProtectedAccount -LocalUser $lu -AdminSet $adminSet)) {
                    Set-PanelAccountEnabled -Account $lu -Enabled $true
                    Write-PanelAuditLog -DataDirectory $DataDirectory -Actor "system" -Action "auto_unban" -Target $lu.Name -Detail "Baneo temporal expirado."
                }
                $toRemove += $entry.Key
            }
        }
    }

    if ($toRemove.Count -gt 0) {
        foreach ($k in $toRemove) {
            $bans.Remove($k)
        }
        Save-BanRecords -DataDirectory $DataDirectory -Bans $bans
    }

    return $toRemove.Count
}

function Get-ServerResourcesSnapshot {
    param(
        [string]$DataDirectory,
        [int]$LicenseSeatLimit = 50
    )

    # CPU total y conteo de núcleos (una sola consulta CIM)
    $cpuLoad = 0
    $physicalCores = 0
    $logicalCores = 0
    try {
        $cpuInfo = @(Get-CimInstance -ClassName Win32_Processor -ErrorAction Stop)
        if ($cpuInfo.Count -gt 0) {
            $avg = ($cpuInfo | Measure-Object -Property LoadPercentage -Average).Average
            $cpuLoad = [Math]::Round([double]$avg, 1)
            $physicalCores = ($cpuInfo | Measure-Object -Property NumberOfCores -Sum).Sum
            $logicalCores = ($cpuInfo | Measure-Object -Property NumberOfLogicalProcessors -Sum).Sum
        }
    } catch {
        $cpuLoad = 0
    }

    # Memoria RAM
    $osInfo = Get-CimInstance -ClassName Win32_OperatingSystem
    $ramTotalGB = [Math]::Round($osInfo.TotalVisibleMemorySize / 1MB, 1)
    $ramFreeGB = [Math]::Round($osInfo.FreePhysicalMemory / 1MB, 1)
    $ramUsedGB = [Math]::Round($ramTotalGB - $ramFreeGB, 1)
    $ramPct = if ($ramTotalGB -gt 0) { [Math]::Round(($ramUsedGB / $ramTotalGB) * 100, 1) } else { 0 }

    # Uptime
    $uptime = (Get-Date) - $osInfo.LastBootUpTime
    $uptimeStr = "{0}d {1}h {2}m" -f $uptime.Days, $uptime.Hours, $uptime.Minutes

    # Discos locales (DriveType = 3)
    $disks = @()
    foreach ($d in @(Get-CimInstance -ClassName Win32_LogicalDisk -Filter "DriveType=3" | Sort-Object DeviceID)) {
        $totalGB = [Math]::Round($d.Size / 1GB, 1)
        $freeGB = [Math]::Round($d.FreeSpace / 1GB, 1)
        $usedGB = [Math]::Round($totalGB - $freeGB, 1)
        $pct = if ($totalGB -gt 0) { [Math]::Round(($usedGB / $totalGB) * 100, 1) } else { 0 }
        $disks += [ordered]@{
            drive     = $d.DeviceID
            label     = $d.VolumeName
            totalGB   = $totalGB
            usedGB    = $usedGB
            freeGB    = $freeGB
            usedPct   = $pct
        }
    }

    # Top 10 procesos por memoria (RAM)
    $topProcesses = @()
    foreach ($p in @(Get-Process | Sort-Object -Property WorkingSet64 -Descending | Select-Object -First 10)) {
        $topProcesses += [ordered]@{
            name     = $p.ProcessName
            pid      = $p.Id
            ramMB    = [Math]::Round($p.WorkingSet64 / 1MB, 1)
            cpuSec   = if ($null -ne $p.CPU) { [Math]::Round($p.CPU, 1) } else { 0 }
        }
    }

    # Servicios clave
    $services = @()
    foreach ($svcName in @("TermService", "cloudflared")) {
        $svc = Get-Service -Name $svcName -ErrorAction SilentlyContinue
        $services += [ordered]@{
            name   = $svcName
            status = if ($svc) { $svc.Status.ToString() } else { "NotInstalled" }
        }
    }

    # Sesiones RDP (solo conteo para no exponer admins)
    $adminSet = Get-PanelAdminMemberSet
    $allSessions = @(Get-RdpSessionsParsed)
    $nonAdminActive = 0
    $nonAdminDisc = 0
    foreach ($s in $allSessions) {
        if ($adminSet.ContainsKey($s.userName.ToLowerInvariant())) { continue }
        if ($s.state -eq "active") { $nonAdminActive++ }
        elseif ($s.state -eq "disconnected") { $nonAdminDisc++ }
    }

    return [ordered]@{
        timestamp = (Get-Date).ToUniversalTime().ToString("o")
        host      = $env:COMPUTERNAME
        uptime    = $uptimeStr
        cpu       = [ordered]@{
            percent       = $cpuLoad
            physicalCores = [int]$physicalCores
            logicalCores  = [int]$logicalCores
        }
        memory    = [ordered]@{
            totalGB = $ramTotalGB
            usedGB  = $ramUsedGB
            freeGB  = $ramFreeGB
            usedPct = $ramPct
        }
        disks        = $disks
        topProcesses = $topProcesses
        services     = $services
        sessions     = [ordered]@{
            active       = $nonAdminActive
            disconnected = $nonAdminDisc
            seatLimit    = $LicenseSeatLimit
        }
    }
}
