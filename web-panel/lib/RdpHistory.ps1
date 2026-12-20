Set-StrictMode -Version Latest

function Get-RdpHistoryLogInfo {
    $log = Get-WinEvent -ListLog "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" -ErrorAction Stop
    if (-not $log.IsEnabled) {
        throw "El registro operativo de TerminalServices está deshabilitado. Habilítalo para registrar conexiones RDP."
    }
    return $log
}

function Get-RdpHistoryEvents {
    param([long]$AfterRecordId)

    $logName = "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
    $xpath = "*[System[(EventID=21 or EventID=23 or EventID=24 or EventID=25) and EventRecordID>$AfterRecordId]]"
    $queryErrors = @()
    $events = @(Get-WinEvent -LogName $logName -FilterXPath $xpath -MaxEvents 500 -Oldest -ErrorAction SilentlyContinue -ErrorVariable queryErrors)
    $unexpected = @($queryErrors | Where-Object { $_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound,*" -and $_.FullyQualifiedErrorId -notlike "NoEventsFound,*" })
    if ($unexpected.Count -gt 0) { throw $unexpected[0] }
    return $events
}

function Get-RdpHistoryLatestRecordId {
    $queryErrors = @()
    $events = @(Get-WinEvent -LogName "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" -MaxEvents 1 -ErrorAction SilentlyContinue -ErrorVariable queryErrors)
    $unexpected = @($queryErrors | Where-Object { $_.FullyQualifiedErrorId -notlike "NoMatchingEventsFound,*" -and $_.FullyQualifiedErrorId -notlike "NoEventsFound,*" })
    if ($unexpected.Count -gt 0) { throw $unexpected[0] }
    if ($events.Count -eq 0) { return [long]0 }
    return [long]$events[0].RecordId
}

function ConvertFrom-RdpHistoryEvent {
    param([object]$Event)

    $xml = [xml]$Event.ToXml()
    $data = $xml.SelectSingleNode("//*[local-name()='UserData']/*")
    $fields = @{}
    if ($null -ne $data) {
        foreach ($field in $data.ChildNodes) { $fields[$field.LocalName] = $field.InnerText }
    }
    $user = if ($fields.ContainsKey("User")) { [string]$fields["User"] } else { "" }
    $sessionId = 0
    if (-not $fields.ContainsKey("SessionID") -or -not [int]::TryParse([string]$fields["SessionID"], [ref]$sessionId)) { return $null }
    $address = if ($fields.ContainsKey("Address")) { [string]$fields["Address"] } else { "" }
    if ([string]::IsNullOrWhiteSpace($user)) { return $null }

    $action = switch ([int]$Event.Id) {
        21 { "login" }
        23 { "logout" }
        24 { "disconnect" }
        25 { "reconnect" }
    }
    if (-not $action) { return $null }

    return [ordered]@{
        recordId = [long]$Event.RecordId
        timestamp = $Event.TimeCreated.ToUniversalTime().ToString("o")
        eventId = [int]$Event.Id
        action = $action
        userName = $user
        sessionId = $sessionId
        address = $address
    }
}

function Get-RdpHistoryState {
    param([string]$DataDirectory)

    $path = Join-Path -Path $DataDirectory -ChildPath "rdp-history.json"
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        return [ordered]@{ cursor = [long]0; sessions = @{}; entries = @(); syncedAt = $null }
    }
    $data = Get-Content -LiteralPath $path -Raw -Encoding UTF8 | ConvertFrom-Json
    $sessions = @{}
    foreach ($property in $data.sessions.PSObject.Properties) { $sessions[$property.Name] = $property.Value }
    return [ordered]@{
        cursor = [long]$data.cursor
        sessions = $sessions
        entries = @($data.entries)
        syncedAt = $data.syncedAt
    }
}

function Save-RdpHistoryState {
    param([string]$DataDirectory, [System.Collections.IDictionary]$State)

    if (-not (Test-Path -LiteralPath $DataDirectory -PathType Container)) {
        New-Item -ItemType Directory -Path $DataDirectory -Force | Out-Null
    }
    $path = Join-Path -Path $DataDirectory -ChildPath "rdp-history.json"
    $temporary = Join-Path -Path $DataDirectory -ChildPath ("rdp-history-{0}.tmp" -f [Guid]::NewGuid())
    try {
        $State | ConvertTo-Json -Depth 12 | Set-Content -LiteralPath $temporary -Encoding UTF8 -ErrorAction Stop
        Move-Item -LiteralPath $temporary -Destination $path -Force -ErrorAction Stop
    } finally {
        if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
    }
}

function Get-RdpHistory {
    param(
        [string]$DataDirectory,
        [string]$UserName = "",
        [string]$Action = "",
        [int]$Offset = 0,
        [int]$Limit = 50,
        [switch]$Exact
    )

    $state = Get-RdpHistoryState -DataDirectory $DataDirectory
    $userFilter = $UserName.Trim()
    $qualified = $userFilter.Contains("\")
    $matching = @($state.entries | Where-Object {
        ($userFilter -eq "" -or
            ($Exact -and [string]::Equals($(if ($qualified) { [string]$_.userName } else { ([string]$_.userName).Split("\")[-1] }), $userFilter, [StringComparison]::OrdinalIgnoreCase)) -or
            (-not $Exact -and $_.userName.IndexOf($userFilter, [StringComparison]::OrdinalIgnoreCase) -ge 0)) -and
        ([string]::IsNullOrWhiteSpace($Action) -or $_.action -eq $Action)
    })
    $entries = @()
    $start = $matching.Count - 1 - $Offset
    $end = [Math]::Max(0, $start - $Limit + 1)
    if ($start -ge 0) {
        for ($i = $start; $i -ge $end; $i--) { $entries += $matching[$i] }
    }
    return [ordered]@{
        entries = $entries
        total = $matching.Count
        offset = $Offset
        limit = $Limit
        syncedAt = $state.syncedAt
    }
}

function Sync-RdpHistory {
    param([string]$DataDirectory)

    $log = Get-RdpHistoryLogInfo
    $state = Get-RdpHistoryState -DataDirectory $DataDirectory
    $cursor = $state.cursor
    $previousSync = $state.syncedAt
    $oldest = [long]$log.OldestRecordNumber
    if ($cursor -gt 0 -and $oldest -gt $cursor + 1) { $cursor = $oldest - 1 }
    $entries = @($state.entries)
    $sessions = $state.sessions
    $known = @{}
    foreach ($entry in $entries) {
        $known["$($entry.recordId)|$($entry.timestamp)|$($entry.eventId)"] = $true
    }
    $changed = $false
    $resetChecked = $false

    while ($true) {
        $events = @(Get-RdpHistoryEvents -AfterRecordId $cursor)
        if ($events.Count -eq 0) {
            if (-not $resetChecked -and $cursor -gt 0 -and (Get-RdpHistoryLatestRecordId) -lt $cursor) {
                $cursor = 0
                $resetChecked = $true
                continue
            }
            break
        }
        foreach ($event in $events) {
            $recordId = [long]$event.RecordId
            if ($recordId -le $cursor) { continue }
            $cursor = $recordId
            $changed = $true
            $entry = ConvertFrom-RdpHistoryEvent -Event $event
            if ($null -eq $entry -or $entry.sessionId -le 0) { continue }
            $identity = "$($entry.recordId)|$($entry.timestamp)|$($entry.eventId)"
            if ($known.ContainsKey($identity)) { continue }
            $known[$identity] = $true
            $shortUser = $entry.userName.Split("\")[-1]
            if ($shortUser -in @("SYSTEM", "LOCAL SERVICE", "NETWORK SERVICE", "ANONYMOUS LOGON") -or
                $shortUser -like "DWM-*" -or $shortUser -like "UMFD-*") { continue }

            $key = [string]$entry.sessionId
            $previous = if ($sessions.ContainsKey($key)) { $sessions[$key] } else { $null }
            $sameUser = $null -ne $previous -and [string]::Equals([string]$previous.userName, $entry.userName, [StringComparison]::OrdinalIgnoreCase)
            $address = $entry.address.Trim()
            if ($address -eq "LOCAL" -or $address -eq "-" -or $address -eq "0.0.0.0" -or $address -eq "::") {
                $sessions[$key] = @{ userName = $entry.userName; remote = $false; address = "" }
                continue
            }
            if ($address -ne "") {
                $sessions[$key] = @{ userName = $entry.userName; remote = $true; address = $address }
            } elseif ($sameUser) {
                if (-not $previous.remote) { continue }
                $address = [string]$previous.address
            } elseif ($entry.sessionId -eq 1) {
                continue
            } else {
                $sessions[$key] = @{ userName = $entry.userName; remote = $true; address = "" }
            }
            $entry.address = $address
            $entries += $entry
        }
    }

    $changed = $changed -or $cursor -ne $state.cursor
    $state.cursor = $cursor
    $state.sessions = $sessions
    $state.entries = $entries
    $state.syncedAt = (Get-Date).ToUniversalTime().ToString("o")
    if ($changed -or $null -eq $previousSync) {
        Save-RdpHistoryState -DataDirectory $DataDirectory -State $state
    }
}
