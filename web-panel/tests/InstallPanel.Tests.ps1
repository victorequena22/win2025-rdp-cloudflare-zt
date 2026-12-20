function Get-PanelInstallerFunction {
    param([string]$Name)

    $path = Join-Path (Split-Path $PSScriptRoot -Parent) "Install-Panel.ps1"
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) { throw ($errors -join [Environment]::NewLine) }
    $function = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq $Name
    }, $true)
    if (-not $function) { throw "No se encontró la función '$Name'." }
    return $function.Extent.Text
}

Describe "Panel installer ACLs" {
    BeforeEach {
        . ([scriptblock]::Create((Get-PanelInstallerFunction "Set-PanelFilePermissions")))
        $script:appliedAcl = $null
        Mock Set-Acl { $script:appliedAcl = $AclObject }
    }

    It "does not apply inheritance flags to files" {
        $script:testAcl = New-Object System.Security.AccessControl.FileSecurity
        Mock Get-Acl { $script:testAcl }
        Mock Test-Path { $false } -ParameterFilter { $PathType -eq "Container" }

        Set-PanelFilePermissions -Path "config.json"

        $script:appliedAcl.AreAccessRulesProtected | Should Be $true
        $rules = @($script:appliedAcl.Access)
        $rules.Count | Should Be 2
        foreach ($rule in $rules) {
            $rule.InheritanceFlags | Should Be ([System.Security.AccessControl.InheritanceFlags]::None)
            $rule.FileSystemRights | Should Be ([System.Security.AccessControl.FileSystemRights]::FullControl)
        }
    }

    It "inherits administrator and system access for directories" {
        $script:testAcl = New-Object System.Security.AccessControl.DirectorySecurity
        Mock Get-Acl { $script:testAcl }
        Mock Test-Path { $true } -ParameterFilter { $PathType -eq "Container" }

        Set-PanelFilePermissions -Path "data"

        $script:appliedAcl.AreAccessRulesProtected | Should Be $true
        $rules = @($script:appliedAcl.Access)
        $rules.Count | Should Be 2
        foreach ($rule in $rules) {
            $rule.InheritanceFlags | Should Be ([System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit)
            $rule.FileSystemRights | Should Be ([System.Security.AccessControl.FileSystemRights]::FullControl)
        }
    }
}

Describe "Panel startup task" {
    BeforeEach {
        . ([scriptblock]::Create((Get-PanelInstallerFunction "Set-PanelStartupTask")))
        $script:registered = $null
        $script:started = $false
        $script:disabled = $false
        $script:taskState = "Ready"
        $script:testStart = Join-Path $TestDrive "panel files\Start-Panel.ps1"
        $script:testConfig = Join-Path $TestDrive "panel files\config custom.json"
        New-Item -ItemType Directory -Path (Split-Path $script:testStart -Parent) -Force | Out-Null
        Set-Content -LiteralPath $script:testStart -Value "# test"
        Set-Content -LiteralPath $script:testConfig -Value "{}"
        Mock Register-ScheduledTask {
            $script:registered = $InputObject
            return [pscustomobject]@{ State = $script:taskState }
        }
        Mock Get-ScheduledTask { return [pscustomobject]@{ State = $script:taskState } }
        Mock Start-ScheduledTask { $script:started = $true }
        Mock Disable-ScheduledTask { $script:disabled = $true }
    }

    It "registers at boot as SYSTEM without a browser and preserves quoted paths" {
        Set-PanelStartupTask -StartScript $script:testStart -ConfigPath $script:testConfig

        $script:registered.Description | Should Be "Inicia el panel web RDP al arrancar Windows."
        $script:registered.Principal.UserId | Should Be "SYSTEM"
        $script:registered.Principal.LogonType | Should Be "ServiceAccount"
        $script:registered.Principal.RunLevel | Should Be "Highest"
        $script:registered.Triggers.Count | Should Be 1
        $script:registered.Triggers[0].CimClass.CimClassName | Should Be "MSFT_TaskBootTrigger"
        $script:registered.Triggers[0].Delay | Should Be "PT30S"
        $script:registered.Settings.MultipleInstances | Should Be "IgnoreNew"
        $script:registered.Settings.StartWhenAvailable | Should Be $true
        $script:registered.Settings.ExecutionTimeLimit | Should Be "PT0S"
        $script:registered.Settings.RestartCount | Should Be 3
        $script:registered.Settings.RestartInterval | Should Be "PT1M"
        $script:registered.Actions[0].WorkingDirectory | Should Be (Split-Path $script:testStart -Parent)
        $script:registered.Actions[0].Execute | Should Match "(pwsh|powershell)\.exe$"
        $script:registered.Actions[0].Arguments | Should Be ('-NoProfile -NonInteractive -ExecutionPolicy Bypass -File "{0}" -ConfigPath "{1}" -NoBrowser' -f $script:testStart, $script:testConfig)
        Assert-MockCalled Register-ScheduledTask -Times 1 -Exactly -Scope It -ParameterFilter { $TaskName -eq "RDP-WebPanel" -and $Force }
        $script:started | Should Be $false
    }

    It "starts immediately only when requested and skips an already running task" {
        Set-PanelStartupTask -StartScript $script:testStart -ConfigPath $script:testConfig -StartNow
        $script:started | Should Be $true
        Assert-MockCalled Start-ScheduledTask -Times 1 -Exactly -Scope It -ParameterFilter { $TaskName -eq "RDP-WebPanel" }

        $script:taskState = "Running"
        $script:started = $false
        Set-PanelStartupTask -StartScript $script:testStart -ConfigPath $script:testConfig -StartNow
        $script:started | Should Be $false
        Assert-MockCalled Start-ScheduledTask -Times 1 -Exactly -Scope It
    }

    It "disables an existing task without registering or starting it" {
        Set-PanelStartupTask -NoStartup

        $script:disabled | Should Be $true
        Assert-MockCalled Disable-ScheduledTask -Times 1 -Exactly -Scope It -ParameterFilter { $TaskName -eq "RDP-WebPanel" }
        Assert-MockCalled Register-ScheduledTask -Times 0 -Exactly -Scope It
        Assert-MockCalled Start-ScheduledTask -Times 0 -Exactly -Scope It
    }

    It "does nothing when opting out without an existing task" {
        Mock Get-ScheduledTask { return $null }

        Set-PanelStartupTask -NoStartup

        Assert-MockCalled Disable-ScheduledTask -Times 0 -Exactly -Scope It
        Assert-MockCalled Register-ScheduledTask -Times 0 -Exactly -Scope It
    }

    It "surfaces failures while querying the task for opt-out" {
        Mock Get-ScheduledTask { Write-Error "Task service failed" -Category PermissionDenied }

        { Set-PanelStartupTask -NoStartup } | Should Throw "Task service failed"
    }

    It "wires startup to the installer and exposes opt-in and opt-out parameters" {
        $path = Join-Path (Split-Path $PSScriptRoot -Parent) "Install-Panel.ps1"
        $tokens = $null
        $errors = $null
        $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
        $ast.ParamBlock.Parameters.Name.VariablePath.UserPath -contains "StartNow" | Should Be $true
        $ast.ParamBlock.Parameters.Name.VariablePath.UserPath -contains "NoStartup" | Should Be $true
        $ast.Extent.Text | Should Match 'Set-PanelStartupTask -StartScript'
        $ast.Extent.Text | Should Match '-ConfigPath \$ConfigPath -NoStartup:\$NoStartup -StartNow:\$StartNow'
        $ast.Extent.Text | Should Match 'if \(\$StartNow -and \$NoStartup\) \{ throw'
    }
}
