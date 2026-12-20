function New-HistoryEvent {
    param([int]$Id, [long]$RecordId, [string]$User = "SERVER\ana", [int]$SessionId = 2, [string]$Address = "")

    $xml = [xml]("<Event><UserData><EventXML><User>$User</User><SessionID>$SessionId</SessionID><Address>$Address</Address></EventXML></UserData></Event>")
    $event = [pscustomobject]@{ Id = $Id; RecordId = $RecordId; TimeCreated = [DateTime]::new(2026, 1, 2, 3, 4, 5, [DateTimeKind]::Utc); Xml = $xml.OuterXml }
    $event | Add-Member -MemberType ScriptMethod -Name ToXml -Value { return $this.Xml }
    return $event
}

Describe "RDP history" {
    BeforeEach {
        . (Join-Path (Join-Path (Split-Path $PSScriptRoot -Parent) "lib") "RdpHistory.ps1")
        $script:historyData = Join-Path $TestDrive ([Guid]::NewGuid().ToString())
        $script:oldest = 1
        $script:events = @()
        $script:latest = 0
        function Get-RdpHistoryLogInfo { return @{ IsEnabled = $true; OldestRecordNumber = $script:oldest } }
        function Get-RdpHistoryEvents {
            param([long]$AfterRecordId)
            return @($script:events | Where-Object { $_.RecordId -gt $AfterRecordId } | Select-Object -First 500)
        }
        function Get-RdpHistoryLatestRecordId { return $script:latest }
    }

    It "records RDP lifecycle including reconnects and logout with the known IP" {
        $script:events = @(
            (New-HistoryEvent 21 10 -Address "10.0.0.5"),
            (New-HistoryEvent 24 11),
            (New-HistoryEvent 25 12 -Address "10.0.0.5"),
            (New-HistoryEvent 23 13)
        )
        $script:latest = 13
        Sync-RdpHistory -DataDirectory $script:historyData
        $history = Get-RdpHistory -DataDirectory $script:historyData

        $history.total | Should Be 4
        ($history.entries.action -join ",") | Should Be "logout,reconnect,disconnect,login"
        $history.entries[0].address | Should Be "10.0.0.5"
        $history.entries[0].timestamp | Should Be "2026-01-02T03:04:05.0000000Z"
        $history.entries[0].sessionId | Should Be 2
        $history.entries[0].userName | Should Be "SERVER\ana"
        $history.entries[0].eventId | Should Be 23
        (Get-RdpHistory -DataDirectory $script:historyData -Action "logout").total | Should Be 1
        (Get-RdpHistory -DataDirectory $script:historyData -UserName "ANA").total | Should Be 4
        (Get-RdpHistory -DataDirectory $script:historyData -UserName "a*").total | Should Be 0
        $page = Get-RdpHistory -DataDirectory $script:historyData -Offset 2 -Limit 1
        $page.entries[0].action | Should Be "disconnect"
        $page.total | Should Be 4
        (Get-RdpHistory -DataDirectory $script:historyData -Offset 4).entries.Count | Should Be 0

        Sync-RdpHistory -DataDirectory $script:historyData
        (Get-RdpHistory -DataDirectory $script:historyData).total | Should Be 4
    }

    It "excludes console and service sessions but retains loopback RDP and administrators" {
        $script:events = @(
            (New-HistoryEvent 21 1 -User "SERVER\console" -SessionId 1 -Address "LOCAL"),
            (New-HistoryEvent 23 2 -User "SERVER\console" -SessionId 1),
            (New-HistoryEvent 23 3 -User "SERVER\unknown" -SessionId 1),
            (New-HistoryEvent 21 4 -User "SERVER\SYSTEM" -SessionId 3 -Address "10.0.0.1"),
            (New-HistoryEvent 21 5 -User "SERVER\administrator" -SessionId 1 -Address "127.0.0.1"),
            (New-HistoryEvent 23 6 -User "SERVER\administrator" -SessionId 1),
            (New-HistoryEvent 21 7 -User "SERVER\other" -SessionId 0 -Address "10.0.0.2")
        )
        $script:latest = 7
        Sync-RdpHistory -DataDirectory $script:historyData
        $history = Get-RdpHistory -DataDirectory $script:historyData

        $history.total | Should Be 2
        $history.entries[0].userName | Should Be "SERVER\administrator"
        $history.entries[0].address | Should Be "127.0.0.1"
    }

    It "finds only the requested account and supports exact qualified names and partial matches" {
        $script:events = @(
            (New-HistoryEvent 21 1 -User "SERVER\ana" -Address "10.0.0.5"),
            (New-HistoryEvent 23 2 -User "SERVER\ana"),
            (New-HistoryEvent 21 3 -User "DOMAIN\ANA" -Address "10.0.0.6"),
            (New-HistoryEvent 21 4 -User "SERVER\juana" -Address "10.0.0.7"),
            (New-HistoryEvent 21 5 -User "SERVER\ana2" -Address "10.0.0.8"),
            (New-HistoryEvent 21 6 -User "DOMAIN\other" -Address "10.0.0.9")
        )
        $script:latest = 6
        Sync-RdpHistory -DataDirectory $script:historyData

        $exact = Get-RdpHistory -DataDirectory $script:historyData -UserName " ANA " -Exact
        $exact.total | Should Be 3
        ($exact.entries.userName -join ",") | Should Be "DOMAIN\ANA,SERVER\ana,SERVER\ana"
        (Get-RdpHistory -DataDirectory $script:historyData -UserName "server\Ana" -Exact).total | Should Be 2
        (Get-RdpHistory -DataDirectory $script:historyData -UserName "ana" -Action "logout" -Exact).total | Should Be 1
        (Get-RdpHistory -DataDirectory $script:historyData -UserName "missing\ana" -Exact).total | Should Be 0
        (Get-RdpHistory -DataDirectory $script:historyData -UserName "ana").total | Should Be 5
        (Get-RdpHistory -DataDirectory $script:historyData -UserName "ANA" -Action "login" -Exact -Offset 1 -Limit 1).entries[0].userName | Should Be "SERVER\ana"
    }

    It "continues after restart, handles a wrapped log and does not duplicate persisted records" {
        $script:events = @((New-HistoryEvent 21 10 -Address "10.0.0.5"), (New-HistoryEvent 23 11))
        $script:latest = 11
        Sync-RdpHistory -DataDirectory $script:historyData
        $script:events = @((New-HistoryEvent 21 20 -Address "10.0.0.6"))
        $script:oldest = 15
        $script:latest = 20
        Sync-RdpHistory -DataDirectory $script:historyData
        Sync-RdpHistory -DataDirectory $script:historyData

        $history = Get-RdpHistory -DataDirectory $script:historyData
        $history.total | Should Be 3
        $history.entries[0].recordId | Should Be 20
        $history.entries[0].address | Should Be "10.0.0.6"
        (Get-RdpHistoryState -DataDirectory $script:historyData).cursor | Should Be 20
    }

    It "recovers when Windows clears and resets record IDs without duplicating old records" {
        $script:events = @((New-HistoryEvent 21 10 -Address "10.0.0.5"))
        $script:latest = 10
        Sync-RdpHistory -DataDirectory $script:historyData
        $script:events = @((New-HistoryEvent 23 2))
        $script:latest = 2
        Sync-RdpHistory -DataDirectory $script:historyData
        $history = Get-RdpHistory -DataDirectory $script:historyData
        $history.total | Should Be 2
        $history.entries[0].recordId | Should Be 2
        $history.entries[0].address | Should Be "10.0.0.5"
        (Get-RdpHistoryState -DataDirectory $script:historyData).cursor | Should Be 2
    }
}
