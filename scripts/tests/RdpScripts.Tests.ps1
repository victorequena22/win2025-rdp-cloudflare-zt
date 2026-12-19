function Get-RdpScriptAst {
    param([string]$Name)

    $path = Join-Path (Split-Path $PSScriptRoot -Parent) $Name
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) {
        throw ($errors -join [Environment]::NewLine)
    }
    return $ast
}

function Get-RdpParameterAst {
    param($Ast, [string]$Name)

    return $Ast.ParamBlock.Parameters | Where-Object { $_.Name.VariablePath.UserPath -eq $Name }
}

Describe "RDP account descriptions" {
    It "accepts the exact description from the account command and the Windows maximum" {
        $ast = Get-RdpScriptAst "03-Crear-Usuario-RDP.ps1"
        $parameter = Get-RdpParameterAst $ast "Description"
        $validator = [scriptblock]::Create("param($($parameter.Extent.Text)) `$Description")
        $limit = (Get-Command New-LocalUser).Parameters["Description"].Attributes |
            Where-Object { $_ -is [System.Management.Automation.ValidateLengthAttribute] }

        $default = & $validator
        $default | Should Not BeNullOrEmpty
        $default.Length | Should BeGreaterThan ($limit.MinLength - 1)
        $default.Length | Should BeLessThan ($limit.MaxLength + 1)
        $scriptValidator = $parameter.Attributes |
            Where-Object { $_ -is [System.Management.Automation.Language.AttributeAst] -and $_.TypeName.Name -eq "ValidateLength" }
        $scriptValidator | Should Not BeNullOrEmpty
        $scriptValidator.PositionalArguments[1].Value | Should Be $limit.MaxLength
        (& $validator -Description "Usuario administrador RDP") | Should Be "Usuario administrador RDP"
        (& $validator -Description "Usuario RDP") | Should Be "Usuario RDP"
        (& $validator -Description ("a" * $limit.MaxLength)).Length | Should Be $limit.MaxLength
        { & $validator -Description ("a" * ($limit.MaxLength + 1)) } | Should Throw
    }

    It "keeps the administrator description in the configuration script within the Windows limit" {
        $ast = Get-RdpScriptAst "02-Configurar-RDP-Cloudflare.ps1"
        $command = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.CommandAst] -and $node.GetCommandName() -eq "New-LocalUser"
        }, $true)
        $description = $null
        for ($i = 0; $i -lt $command.CommandElements.Count; $i++) {
            if ($command.CommandElements[$i] -is [System.Management.Automation.Language.CommandParameterAst] -and
                $command.CommandElements[$i].ParameterName -eq "Description") {
                $description = $command.CommandElements[$i + 1].Value
                break
            }
        }

        $limit = (Get-Command New-LocalUser).Parameters["Description"].Attributes |
            Where-Object { $_ -is [System.Management.Automation.ValidateLengthAttribute] }
        $description | Should Be "Usuario administrador RDP"
        $description.Length | Should BeLessThan ($limit.MaxLength + 1)
    }
}

Describe "RDP loopback connectivity" {
    BeforeEach {
        $ast = Get-RdpScriptAst "02-Configurar-RDP-Cloudflare.ps1"
        $function = $ast.Find({
            param($node)
            $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and
                $node.Name -eq "Test-RdpLoopbackConnection"
        }, $true)
        . ([scriptblock]::Create($function.Extent.Text))
    }

    It "returns true when the configured endpoint accepts TCP" {
        Mock Test-NetConnection { [pscustomobject]@{ TcpTestSucceeded = $true } }
        Mock Write-Host {}

        Test-RdpLoopbackConnection -LoopbackIP "10.10.0.5" -Port 3389 | Should Be $true
        Assert-MockCalled Test-NetConnection -Times 1 -Exactly -ParameterFilter {
            $ComputerName -eq "10.10.0.5" -and $Port -eq 3389
        }
    }

    It "returns false and reports the endpoint when TCP fails" {
        Mock Test-NetConnection { [pscustomobject]@{ TcpTestSucceeded = $false } }
        Mock Write-Warning {}

        Test-RdpLoopbackConnection -LoopbackIP "10.10.0.5" -Port 3389 | Should Be $false
        Assert-MockCalled Write-Warning -Times 1 -Exactly -ParameterFilter {
            $Message -like "*10.10.0.5:3389*" -and $Message -like "*-AllowedConnectorIPs*"
        }
    }
}
