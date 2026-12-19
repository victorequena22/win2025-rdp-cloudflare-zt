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
