function Get-PanelCookieFunction {
    $path = Join-Path (Join-Path (Split-Path $PSScriptRoot -Parent) "lib") "RdpHelpers.ps1"
    $tokens = $null
    $errors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($path, [ref]$tokens, [ref]$errors)
    if ($errors.Count -gt 0) { throw ($errors -join [Environment]::NewLine) }
    $function = $ast.Find({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $node.Name -eq "Set-PanelSessionCookieSameSite"
    }, $true)
    if (-not $function) { throw "No se encontró la función de cookies." }
    return $function.Extent.Text
}

Describe "Panel session cookies" {
    BeforeEach {
        . ([scriptblock]::Create((Get-PanelCookieFunction)))
        $script:headers = New-Object System.Net.WebHeaderCollection
    }

    It "sets Strict on the session cookie without changing other cookies or flags" {
        $script:headers.Add("Set-Cookie", "pode.sid=abc; HttpOnly; Secure; Path=/; Max-Age=1800")
        $script:headers.Add("Set-Cookie", "other=xyz; Path=/")

        Set-PanelSessionCookieSameSite -Headers $script:headers

        $cookies = @($script:headers.GetValues("Set-Cookie"))
        $cookies.Count | Should Be 2
        $cookies[0] | Should Be "pode.sid=abc; HttpOnly; Secure; Path=/; Max-Age=1800; SameSite=Strict"
        $cookies[1] | Should Be "other=xyz; Path=/"
    }

    It "also secures the logout cookie and does not duplicate the attribute" {
        $script:headers.Add("Set-Cookie", "pode.sid=abc; Discard; HttpOnly; Secure; Path=/; Max-Age=0; SameSite=Lax")

        Set-PanelSessionCookieSameSite -Headers $script:headers
        Set-PanelSessionCookieSameSite -Headers $script:headers

        $cookies = @($script:headers.GetValues("Set-Cookie"))
        $cookies.Count | Should Be 1
        $cookies[0] | Should Be "pode.sid=abc; Discard; HttpOnly; Secure; Path=/; Max-Age=0; SameSite=Strict"
    }

    It "does not create cookies when none were issued" {
        Set-PanelSessionCookieSameSite -Headers $script:headers
        $script:headers.Count | Should Be 0
    }

    It "supports Pode's Get header API and preserves multiple cookies" {
        $headers = New-Object PSObject -Property @{ Values = @{} }
        $headers | Add-Member -MemberType ScriptMethod -Name Get -Value {
            param($name)
            return $this.Values[$name]
        }
        $headers | Add-Member -MemberType ScriptMethod -Name Add -Value {
            param($name, $value)
            if (-not $this.Values.ContainsKey($name)) { $this.Values[$name] = @() }
            $this.Values[$name] += $value
        }
        $headers | Add-Member -MemberType ScriptMethod -Name Remove -Value {
            param($name)
            $this.Values.Remove($name)
        }
        $headers.Add("Set-Cookie", "pode.sid=abc; HttpOnly; Secure")
        $headers.Add("Set-Cookie", "other=xyz")

        Set-PanelSessionCookieSameSite -Headers $headers

        $cookies = @($headers.Get("Set-Cookie"))
        $cookies.Count | Should Be 2
        $cookies[0] | Should Be "pode.sid=abc; HttpOnly; Secure; SameSite=Strict"
        $cookies[1] | Should Be "other=xyz"
    }
}
