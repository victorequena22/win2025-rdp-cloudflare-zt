function Get-RdpDirectoryFunction {
    $path = Join-Path (Split-Path $PSScriptRoot -Parent) "03-Crear-Usuario-RDP.ps1"
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) { throw ($errors -join [Environment]::NewLine) }
    $function = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq "Set-DirectoryRdpUser"
    }, $true)
    if (-not $function) { throw "No se encontró la función de Active Directory." }
    return $function.Extent.Text
}

function Get-ADDomain { param($Current,$Server,$ErrorAction) return @{ DNSRoot = "ejemplo.test"; UsersContainer = "CN=Users,DC=ejemplo,DC=test" } }
function Get-ADObject { param($Identity,$Server,$ErrorAction) $script:directoryCalls += "object:$Identity"; return @{} }
function Get-ADGroup { param($Identity,$Server,$ErrorAction) $script:directoryCalls += "group:$Identity"; return [pscustomobject]@{ Name = $Identity; DistinguishedName = "CN=$Identity,DC=ejemplo,DC=test" } }
function Get-ADUser { param($Filter,$Properties,$Server,$ErrorAction) return $script:directoryUser }
function Get-ADGroupMember { param($Identity,$Server,$ErrorAction,[switch]$Recursive) return $script:directoryMembers }
function New-ADUser {
    param($Name,$SamAccountName,$UserPrincipalName,$AccountPassword,$Enabled,$Path,$DisplayName,$Description,$PasswordNeverExpires,$Server,$ErrorAction)
    $script:directoryCalls += "create:$Name"
    $script:directoryCreated = @{ Name = $Name; Path = $Path; UPN = $UserPrincipalName; Password = $AccountPassword; Enabled = $Enabled; PasswordNeverExpires = $PasswordNeverExpires }
    $script:directoryUser = [pscustomobject]@{ DistinguishedName = "CN=$Name,$Path"; Enabled = $true; PasswordNeverExpires = $PasswordNeverExpires }
}
function Enable-ADAccount { param($Identity,$Server,$ErrorAction) $script:directoryCalls += "enable:$Identity" }
function Set-ADAccountPassword { param($Identity,$NewPassword,$Server,$ErrorAction,[switch]$Reset) $script:directoryCalls += "password:$Identity"; $script:directoryPassword = $NewPassword }
function Set-ADUser { param($Identity,$PasswordNeverExpires,$Server,$ErrorAction) $script:directoryCalls += "never:$Identity" }
function Add-ADGroupMember { param($Identity,$Members,$Server,$ErrorAction) $script:directoryCalls += "member:$Identity" }
function Read-ConfirmedSecurePassword { param($TargetUser) $script:directoryCalls += "prompt:$TargetUser"; return (ConvertTo-SecureString "test-password" -AsPlainText -Force) }

Describe "Active Directory RDP accounts" {
    BeforeEach {
        . ([scriptblock]::Create((Get-RdpDirectoryFunction)))
        $script:directoryCalls = @()
        $script:directoryUser = $null
        $script:directoryMembers = @()
        $script:directoryCreated = $null
        $script:directoryPassword = $null
        Mock Write-Host {}
    }

    It "creates in the domain users container and adds to the built-in RDP group" {
        $password = ConvertTo-SecureString "test-password" -AsPlainText -Force
        Set-DirectoryRdpUser -UserName "ana" -FullName "Ana" -Description "RDP" -Password $password

        $script:directoryCreated.Path | Should Be "CN=Users,DC=ejemplo,DC=test"
        $script:directoryCreated.UPN | Should Be "ana@ejemplo.test"
        $script:directoryCreated.Password | Should Be $password
        $script:directoryCreated.Enabled | Should Be $true
        ($script:directoryCalls -contains "group:S-1-5-32-555") | Should Be $true
        ($script:directoryCalls -contains "member:CN=S-1-5-32-555,DC=ejemplo,DC=test") | Should Be $true
    }

    It "uses an explicit OU and group and does not prompt for a supplied password" {
        $password = ConvertTo-SecureString "test-password" -AsPlainText -Force
        Set-DirectoryRdpUser -UserName "ana" -FullName "Ana" -Description "RDP" -Password $password -OrganizationalUnit "OU=RDP,DC=ejemplo,DC=test" -ADGroup "RDP-Usuarios" -Server "dc01"

        $script:directoryCreated.Path | Should Be "OU=RDP,DC=ejemplo,DC=test"
        ($script:directoryCalls -contains "object:OU=RDP,DC=ejemplo,DC=test") | Should Be $true
        ($script:directoryCalls -contains "member:CN=RDP-Usuarios,DC=ejemplo,DC=test") | Should Be $true
        ($script:directoryCalls -contains "prompt:ana") | Should Be $false
    }

    It "reenables an existing account and updates its password only when requested" {
        $script:directoryUser = [pscustomobject]@{ DistinguishedName = "CN=ana,DC=ejemplo,DC=test"; Enabled = $false; PasswordNeverExpires = $false }
        $password = ConvertTo-SecureString "new-password" -AsPlainText -Force

        Set-DirectoryRdpUser -UserName "ana" -FullName "Ana" -Description "RDP" -Password $password -PasswordNeverExpires $true

        ($script:directoryCalls -contains "enable:CN=ana,DC=ejemplo,DC=test") | Should Be $true
        ($script:directoryCalls -contains "password:CN=ana,DC=ejemplo,DC=test") | Should Be $true
        ($script:directoryCalls -contains "never:CN=ana,DC=ejemplo,DC=test") | Should Be $true
        ($script:directoryCalls -contains "create:ana") | Should Be $false
        $script:directoryPassword | Should Be $password
    }

    It "does not add a user who already belongs to the group" {
        $script:directoryUser = [pscustomobject]@{ DistinguishedName = "CN=ana,DC=ejemplo,DC=test"; Enabled = $true; PasswordNeverExpires = $false }
        $script:directoryMembers = @([pscustomobject]@{ DistinguishedName = "CN=ana,DC=ejemplo,DC=test" })

        Set-DirectoryRdpUser -UserName "ana" -FullName "Ana" -Description "RDP"

        ($script:directoryCalls -contains "member:CN=S-1-5-32-555,DC=ejemplo,DC=test") | Should Be $false
        ($script:directoryCalls -contains "prompt:ana") | Should Be $false
    }

    It "does not create or change anything with WhatIf" {
        Set-DirectoryRdpUser -UserName "ana" -FullName "Ana" -Description "RDP" -WhatIf

        ($script:directoryCalls -contains "group:S-1-5-32-555") | Should Be $true
        ($script:directoryCalls -contains "create:ana") | Should Be $false
        ($script:directoryCalls -contains "prompt:ana") | Should Be $false
        ($script:directoryCalls -contains "member:CN=S-1-5-32-555,DC=ejemplo,DC=test") | Should Be $false
    }

    It "automatically selects AD for joined servers and DCs while preserving LocalOnly" {
        $path = Join-Path (Split-Path $PSScriptRoot -Parent) "03-Crear-Usuario-RDP.ps1"
        $source = Get-Content -LiteralPath $path -Raw
        $source | Should Match '\$useActiveDirectory = -not \$LocalOnly -and \(\$ActiveDirectory -or \$isDomainController -or \$computer\.PartOfDomain\)'
        $source | Should Match 'if \(\$LocalOnly -and \$isDomainController\)'
        $source | Should Match 'if \(\$AsAdmin\) \{ throw "En Active Directory'
    }
}
