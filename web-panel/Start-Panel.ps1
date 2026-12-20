<#
.SYNOPSIS
    Inicia el panel web local (PowerShell + Pode) para gestión de usuarios RDP
    no administradores, accesible únicamente dentro de Cloudflare One Client (WARP).

.DESCRIPTION
    Escucha exclusivamente por HTTPS en la IP Loopback configurada en config.json
    (por defecto 10.10.0.5:8443). Provee las siguientes funciones:
      1. Alta de usuario (solo RDP S-1-5-32-555; reasignación de cuentas revocadas).
      2. Baja de usuario (revoca RDP + cierre de sesión; conserva la cuenta y libera cupo).
      3. Baneo (cierre de sesión + deshabilita cuenta + motivo/duración opcional + desbaneo).
      4. Cierre forzado de sesión (quser/logoff solo no administradores).
      5. Monitoreo de recursos (CPU, RAM, discos, procesos, servicios y sesiones).
      6. Historial persistente de entradas y salidas RDP desde el registro de Windows.

    Gestiona cuentas de Active Directory en equipos unidos al dominio y cuentas
    locales en grupos de trabajo. DirectoryRdpGroup permite indicar otro grupo AD.

    Antes de ejecutar por primera vez, corre .\Install-Panel.ps1.

.PARAMETER ConfigPath
    Ruta al archivo config.json generado por Install-Panel.ps1.
.PARAMETER NoBrowser
    No abre el navegador automáticamente al iniciar el panel.
#>

#Requires -RunAsAdministrator
param(
    [string]$ConfigPath = (Join-Path -Path $PSScriptRoot -ChildPath "config.json"),
    [switch]$NoBrowser
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

if (-not (Test-Path -Path $ConfigPath)) {
    throw "No se encontró '$ConfigPath'. Ejecuta primero .\Install-Panel.ps1 para generar la configuración y el certificado TLS."
}

if (-not (Get-Module -ListAvailable -Name "Pode")) {
    throw "El módulo 'Pode' no está instalado. Ejecuta primero .\Install-Panel.ps1."
}

Import-Module -Name "Pode" -ErrorAction Stop

$rawConfig = Get-Content -Path $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
$panelRoot = $PSScriptRoot
$dataDir = if ([System.IO.Path]::IsPathRooted($rawConfig.DataDirectory)) {
    $rawConfig.DataDirectory
} else {
    [System.IO.Path]::GetFullPath((Join-Path -Path $panelRoot -ChildPath $rawConfig.DataDirectory))
}

if (-not (Test-Path -Path $dataDir)) {
    New-Item -ItemType Directory -Path $dataDir -Force | Out-Null
}

$helpersPath = Join-Path -Path $panelRoot -ChildPath "lib\RdpHelpers.ps1"
$historyHelpersPath = Join-Path -Path $panelRoot -ChildPath "lib\RdpHistory.ps1"
$publicPath = Join-Path -Path $panelRoot -ChildPath "public"

$serverConfig = @{
    ListenAddress         = [string]$rawConfig.ListenAddress
    Port                  = [int]$rawConfig.Port
    LicenseSeatLimit      = [int]$rawConfig.LicenseSeatLimit
    SessionTimeoutSeconds = [int]$rawConfig.SessionTimeoutSeconds
    CertificateThumbprint = [string]$rawConfig.CertificateThumbprint
    SessionSecret         = [string]$rawConfig.SessionSecret
    OperatorUser          = [string]$rawConfig.OperatorUser
    PasswordSalt          = [string]$rawConfig.PasswordSalt
    PasswordHash          = [string]$rawConfig.PasswordHash
    PasswordIterations    = [int]$rawConfig.PasswordIterations
    DataDirectory         = $dataDir
    DirectoryRdpGroup     = if ($rawConfig.PSObject.Properties.Name -contains "DirectoryRdpGroup") { [string]$rawConfig.DirectoryRdpGroup } else { "" }
}

# Verificar que no haya quedado una configuración de ejemplo sin inicializar
if ($serverConfig.SessionSecret -like "REPLACE_*" -or $serverConfig.PasswordHash -like "REPLACE_*") {
    throw "config.json contiene valores de plantilla. Ejecuta .\Install-Panel.ps1 para inicializar credenciales y secretos."
}

# Verificar que la IP de escucha esté realmente asignada en el equipo
if ($serverConfig.ListenAddress -notin @("127.0.0.1", "localhost")) {
    $hasListenIP = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $serverConfig.ListenAddress -ErrorAction SilentlyContinue
    if (-not $hasListenIP) {
        throw "La IP de escucha '$($serverConfig.ListenAddress)' no está configurada en este servidor. Ejecuta primero 01-Configurar-Loopback-Cloudflare.ps1."
    }
}

if ($serverConfig.ListenAddress -in @("0.0.0.0", "*")) {
    throw "El panel no puede escuchar en todas las interfaces."
}
if (-not (Test-Path -LiteralPath (Join-Path -Path $publicPath -ChildPath "index.html"))) {
    throw "No se encontró la interfaz web en '$publicPath'."
}

$browserJob = $null
Write-Host "Interfaz web: https://$($serverConfig.ListenAddress):$($serverConfig.Port)/"
if (-not $NoBrowser) {
    $browserJob = Start-Job -ScriptBlock {
        param($Address, $Port)
        $deadline = (Get-Date).AddSeconds(20)
        while ((Get-Date) -lt $deadline) {
            $client = New-Object System.Net.Sockets.TcpClient
            try {
                $client.Connect($Address, $Port)
                if ($client.Connected) {
                    $url = "https://${Address}:${Port}/"
                    Start-Process -FilePath $url -ErrorAction Stop
                    return
                }
            } catch [System.Net.Sockets.SocketException] {
                Start-Sleep -Milliseconds 500
            } catch [System.Management.Automation.MethodInvocationException] {
                if ($_.Exception.InnerException -isnot [System.Net.Sockets.SocketException]) { throw }
                Start-Sleep -Milliseconds 500
            } finally {
                $client.Dispose()
            }
        }
        throw "El panel no empezó a escuchar en ${Address}:${Port} dentro de 20 segundos."
    } -ArgumentList $serverConfig.ListenAddress, $serverConfig.Port
}

try {
Start-PodeServer -RootPath $panelRoot -Threads 2 -ScriptBlock {
    # Guardar configuración compartida en estado de Pode
    Set-PodeState -Name "Config" -Value $serverConfig | Out-Null
    Set-PodeState -Name "LoginAttempts" -Value @{} | Out-Null

    # Cargar helpers en todos los runspaces de Pode
    Use-PodeScript -Path $helpersPath
    Use-PodeScript -Path $historyHelpersPath
    . $historyHelpersPath

    # 1. Endpoint HTTPS exclusivamente en la IP Loopback (nunca en 0.0.0.0)
    if (-not [string]::IsNullOrWhiteSpace($serverConfig.CertificateThumbprint)) {
        Add-PodeEndpoint `
            -Address $serverConfig.ListenAddress `
            -Port $serverConfig.Port `
            -Protocol Https `
            -CertificateThumbprint $serverConfig.CertificateThumbprint `
            -CertificateStoreName My `
            -CertificateStoreLocation LocalMachine
    } else {
        Add-PodeEndpoint `
            -Address $serverConfig.ListenAddress `
            -Port $serverConfig.Port `
            -Protocol Https `
            -SelfSigned
    }

    # 2. Sesiones seguras en cookie HttpOnly + Secure + SameSite=Strict
    Enable-PodeSessionMiddleware `
        -Secret $serverConfig.SessionSecret `
        -Duration $serverConfig.SessionTimeoutSeconds `
        -Extend `
        -HttpOnly `
        -Secure

    # 3. Cabeceras de seguridad (CSP estricta sin CDNs externos)
    Add-PodeMiddleware -Name "SecurityHeaders" -ScriptBlock {
        Set-PodeHeader -Name "Content-Security-Policy" -Value "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
        Set-PodeHeader -Name "X-Content-Type-Options" -Value "nosniff"
        Set-PodeHeader -Name "X-Frame-Options" -Value "DENY"
        Set-PodeHeader -Name "Referrer-Policy" -Value "no-referrer"
        if ($WebEvent.Path -like "/api/*") {
            Set-PodeHeader -Name "Cache-Control" -Value "no-store"
        }
        Set-PanelSessionCookieSameSite -Headers $WebEvent.Response.Headers
        return $true
    }

    # 4. Archivos estáticos de la interfaz web
    Add-PodeStaticRoute -Path "/" -Source $publicPath -Defaults @("index.html")

    # 5. Tarea programada: desbanear automáticamente baneos temporales expirados (cada minuto)
    Add-PodeSchedule -Name "AutoUnbanExpired" -Cron "* * * * *" -ScriptBlock {
        $cfg = Get-PodeState -Name "Config"
        Lock-PodeObject -ScriptBlock {
            Invoke-ExpiredBanCleanup -DataDirectory $cfg.DataDirectory | Out-Null
        }
    }

    Add-PodeSchedule -Name "SyncRdpHistory" -Cron "* * * * *" -ScriptBlock {
        $cfg = Get-PodeState -Name "Config"
        try {
            Lock-PodeObject -ScriptBlock {
                Sync-RdpHistory -DataDirectory $cfg.DataDirectory
            }
        } catch {
            Write-Warning "No se pudo sincronizar el historial RDP: $($_.Exception.Message)"
        }
    }

    try {
        Sync-RdpHistory -DataDirectory $serverConfig.DataDirectory
    } catch {
        Write-Warning "No se pudo sincronizar el historial RDP al iniciar: $($_.Exception.Message)"
    }

    #region Autenticación (login / logout / estado)

    Add-PodeRoute -Method Get -Path "/api/auth/me" -ScriptBlock {
        $cfg = Get-PodeState -Name "Config"
        $isAuth = ($null -ne $WebEvent.Session.Data -and $WebEvent.Session.Data.Auth -eq $true)
        if ($isAuth) {
            Write-PodeJsonResponse -Value @{
                authenticated = $true
                user          = $WebEvent.Session.Data.User
                csrfToken     = $WebEvent.Session.Data.CsrfToken
                seatLimit     = $cfg.LicenseSeatLimit
                listenAddress = $cfg.ListenAddress
            }
        } else {
            Write-PodeJsonResponse -Value @{
                authenticated = $false
                listenAddress = $cfg.ListenAddress
            }
        }
    }

    Add-PodeRoute -Method Post -Path "/api/auth/login" -ScriptBlock {
        $cfg = Get-PodeState -Name "Config"
        $clientIP = $WebEvent.Request.RemoteEndPoint.Address.ToString()
        $now = (Get-Date).ToUniversalTime()

        # Límite de intentos: máx. 5 fallos cada 5 minutos por IP
        $blocked = $false
        Lock-PodeObject -ScriptBlock {
            $attempts = Get-PodeState -Name "LoginAttempts"
            if ($attempts.ContainsKey($clientIP)) {
                $rec = $attempts[$clientIP]
                if ($rec.count -ge 5 -and $rec.until -gt $now) {
                    $blocked = $true
                } elseif ($rec.until -le $now) {
                    $attempts.Remove($clientIP)
                }
            }
        }

        if ($blocked) {
            Write-PodeJsonResponse -StatusCode 429 -Value @{
                error = "Demasiados intentos fallidos. Espera 5 minutos antes de reintentar."
            }
            return
        }

        $body = $WebEvent.Data
        $user = [string]$body.username
        $pass = [string]$body.password

        $userMatch = [string]::Equals($user, $cfg.OperatorUser, [System.StringComparison]::OrdinalIgnoreCase)
        $passMatch = Test-OperatorPassword `
            -Password $pass `
            -SaltBase64 $cfg.PasswordSalt `
            -ExpectedHashBase64 $cfg.PasswordHash `
            -Iterations $cfg.PasswordIterations

        if ($userMatch -and $passMatch) {
            Lock-PodeObject -ScriptBlock {
                $attempts = Get-PodeState -Name "LoginAttempts"
                $attempts.Remove($clientIP)
                Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $cfg.OperatorUser -Action "login" -Detail "Desde $clientIP"
            }

            $csrfBytes = New-Object byte[] 32
            $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
            try { $rng.GetBytes($csrfBytes) } finally { $rng.Dispose() }
            $csrfToken = [Convert]::ToBase64String($csrfBytes)

            $WebEvent.Session.Data.Auth = $true
            $WebEvent.Session.Data.User = $cfg.OperatorUser
            $WebEvent.Session.Data.CsrfToken = $csrfToken

            Write-PodeJsonResponse -Value @{
                ok        = $true
                user      = $cfg.OperatorUser
                csrfToken = $csrfToken
            }
        } else {
            Lock-PodeObject -ScriptBlock {
                $attempts = Get-PodeState -Name "LoginAttempts"
                $count = if ($attempts.ContainsKey($clientIP)) { $attempts[$clientIP].count + 1 } else { 1 }
                $attempts[$clientIP] = @{
                    count = $count
                    until = $now.AddMinutes(5)
                }
                Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $user -Action "login_failed" -Result "denied" -Detail "Desde $clientIP"
            }

            Write-PodeJsonResponse -StatusCode 401 -Value @{
                error = "Usuario o contraseña incorrectos."
            }
        }
    }

    Add-PodeRoute -Method Post -Path "/api/auth/logout" -ScriptBlock {
        $cfg = Get-PodeState -Name "Config"
        if ($null -eq $WebEvent.Session.Data -or $WebEvent.Session.Data.Auth -ne $true) {
            Write-PodeJsonResponse -StatusCode 401 -Value @{ error = "No autenticado." }
            return
        }
        $sentToken = [string]$WebEvent.Request.Headers["X-CSRF-Token"]
        $expectedToken = [string]$WebEvent.Session.Data.CsrfToken
        $validCsrf = ConvertTo-FixedTimeEqual `
            -A ([System.Text.Encoding]::UTF8.GetBytes($sentToken)) `
            -B ([System.Text.Encoding]::UTF8.GetBytes($expectedToken))
        if (-not $validCsrf) {
            Write-PodeJsonResponse -StatusCode 403 -Value @{ error = "Token CSRF inválido." }
            return
        }

        $actor = $WebEvent.Session.Data.User
        Remove-PodeSession
        Set-PanelSessionCookieSameSite -Headers $WebEvent.Response.Headers
        Lock-PodeObject -ScriptBlock {
            Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $actor -Action "logout"
        }
        Write-PodeJsonResponse -Value @{ ok = $true }
    }

    #endregion

    #region Función 1, 2 y 3: Usuarios RDP (Listar / Alta / Reasignar / Baja / Baneo / Desbaneo)

    Add-PodeRoute -Method Get -Path "/api/users" -ScriptBlock {
        if (-not ($null -ne $WebEvent.Session.Data -and $WebEvent.Session.Data.Auth -eq $true)) {
            Write-PodeJsonResponse -StatusCode 401 -Value @{ error = "Sesión expirada o no iniciada." }
            return
        }
        $cfg = Get-PodeState -Name "Config"
        $snapshot = $null
        try {
            Lock-PodeObject -ScriptBlock {
                Invoke-ExpiredBanCleanup -DataDirectory $cfg.DataDirectory | Out-Null
                $snapshot = Get-ManagedUsersSnapshot -DataDirectory $cfg.DataDirectory -LicenseSeatLimit $cfg.LicenseSeatLimit -DirectoryRdpGroup $cfg.DirectoryRdpGroup
            }
            Write-PodeJsonResponse -Value $snapshot
        } catch {
            Write-Warning "No se pudieron consultar las cuentas RDP: $($_.Exception.Message)"
            Write-PodeJsonResponse -StatusCode 503 -Value @{ error = "No se pudieron consultar las cuentas RDP: $($_.Exception.Message)" }
        }
    }

    Add-PodeRoute -Method Post -Path "/api/users/create" -ScriptBlock {
        if ($null -eq $WebEvent.Session.Data -or $WebEvent.Session.Data.Auth -ne $true) {
            Write-PodeJsonResponse -StatusCode 401 -Value @{ error = "Sesión expirada o no iniciada." }
            return
        }
        $sentCsrf = [string]$WebEvent.Request.Headers["X-CSRF-Token"]
        $expCsrf = [string]$WebEvent.Session.Data.CsrfToken
        if ([string]::IsNullOrEmpty($expCsrf) -or -not (ConvertTo-FixedTimeEqual -A ([Text.Encoding]::UTF8.GetBytes($sentCsrf)) -B ([Text.Encoding]::UTF8.GetBytes($expCsrf)))) {
            Write-PodeJsonResponse -StatusCode 403 -Value @{ error = "Token CSRF inválido." }
            return
        }

        $cfg = Get-PodeState -Name "Config"
        $actor = [string]$WebEvent.Session.Data.User
        $body = $WebEvent.Data
        $userName = ([string]$body.userName).Trim()
        $fullName = ([string]$body.fullName).Trim()
        $password = [string]$body.password
        $description = ([string]$body.description).Trim()

        if (-not (Test-ValidRdpUserName -UserName $userName)) {
            Write-PodeJsonResponse -StatusCode 400 -Value @{ error = "Nombre inválido. Usa 1–20 caracteres: letras, números, punto, guion o guion bajo." }
            return
        }
        if ([string]::IsNullOrEmpty($password) -or $password.Length -lt 8) {
            Write-PodeJsonResponse -StatusCode 400 -Value @{ error = "La contraseña debe tener al menos 8 caracteres y cumplir la política de complejidad de Windows." }
            return
        }
        if ([string]::IsNullOrWhiteSpace($fullName)) { $fullName = $userName }
        if ($fullName.Length -gt 64) { $fullName = $fullName.Substring(0, 64) }
        if ([string]::IsNullOrWhiteSpace($description)) { $description = "Usuario RDP gestionado vía panel" }
        if ($description.Length -gt 48) { $description = $description.Substring(0, 48) }

        $result = $null
        Lock-PodeObject -ScriptBlock {
            $existing = Get-PanelAccount -Name $userName
            if ($existing) {
                $result = @{ code = 409; payload = @{ error = "El usuario '$userName' ya existe. Si estaba revocado, usa el botón 'Reasignar RDP'." } }
                return
            }

            $snap = Get-ManagedUsersSnapshot -DataDirectory $cfg.DataDirectory -LicenseSeatLimit $cfg.LicenseSeatLimit -DirectoryRdpGroup $cfg.DirectoryRdpGroup
            if ($snap.summary.seatsUsed -ge $cfg.LicenseSeatLimit) {
                $result = @{ code = 409; payload = @{ error = "Límite de cupos alcanzado ($($snap.summary.seatsUsed)/$($cfg.LicenseSeatLimit)). Da de baja un usuario para liberar un cupo antes de crear otro." } }
                return
            }

            $account = $null
            $granted = $false
            try {
                $secPwd = ConvertTo-SecureString -String $password -AsPlainText -Force
                $account = New-PanelAccount -Name $userName -Password $secPwd -FullName $fullName -Description $description

                # Solo se agrega al grupo RDP, nunca a Administradores.
                Set-PanelRdpAccess -Account $account -Grant $true -DirectoryRdpGroup $cfg.DirectoryRdpGroup
                $granted = $true

                Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $actor -Action "create_user" -Target $userName -Detail "Alta solo RDP"
                $result = @{ code = 201; payload = @{ ok = $true; message = "Usuario '$userName' creado con acceso RDP." } }
            } catch {
                $errorMessage = $_.Exception.Message
                if ($account -and -not $granted) {
                    try { Remove-PanelAccount -Account $account }
                    catch { $errorMessage += " No se pudo eliminar la cuenta recién creada: $($_.Exception.Message)" }
                }
                Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $actor -Action "create_user" -Target $userName -Result "error" -Detail $errorMessage
                $result = @{ code = 400; payload = @{ error = "No se pudo crear el usuario: $errorMessage" } }
            }
        }
        $password = $null
        Write-PodeJsonResponse -StatusCode $result.code -Value $result.payload
    }

    Add-PodeRoute -Method Post -Path "/api/users/reassign" -ScriptBlock {
        if ($null -eq $WebEvent.Session.Data -or $WebEvent.Session.Data.Auth -ne $true) {
            Write-PodeJsonResponse -StatusCode 401 -Value @{ error = "Sesión expirada o no iniciada." }
            return
        }
        $sentCsrf = [string]$WebEvent.Request.Headers["X-CSRF-Token"]
        $expCsrf = [string]$WebEvent.Session.Data.CsrfToken
        if ([string]::IsNullOrEmpty($expCsrf) -or -not (ConvertTo-FixedTimeEqual -A ([Text.Encoding]::UTF8.GetBytes($sentCsrf)) -B ([Text.Encoding]::UTF8.GetBytes($expCsrf)))) {
            Write-PodeJsonResponse -StatusCode 403 -Value @{ error = "Token CSRF inválido." }
            return
        }

        $cfg = Get-PodeState -Name "Config"
        $actor = [string]$WebEvent.Session.Data.User
        $userName = ([string]$WebEvent.Data.userName).Trim()

        if (-not (Test-ValidRdpUserName -UserName $userName)) {
            Write-PodeJsonResponse -StatusCode 400 -Value @{ error = "Nombre de usuario inválido." }
            return
        }

        $result = $null
        Lock-PodeObject -ScriptBlock {
            $lu = Get-PanelAccount -Name $userName
            if (-not $lu) {
                $result = @{ code = 404; payload = @{ error = "Usuario no encontrado." } }
                return
            }
            if (Test-IsProtectedAccount -LocalUser $lu) {
                Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $actor -Action "reassign_blocked" -Target $userName -Result "denied" -Detail "Intento sobre cuenta protegida"
                $result = @{ code = 403; payload = @{ error = "Operación bloqueada: no se pueden modificar cuentas administradoras o protegidas." } }
                return
            }

            $bans = Read-BanRecords -DataDirectory $cfg.DataDirectory
            if ($bans.ContainsKey($lu.Name.ToLowerInvariant()) -or -not $lu.Enabled) {
                $result = @{ code = 409; payload = @{ error = "El usuario está baneado. Usa 'Desbanear' primero." } }
                return
            }

            $snap = Get-ManagedUsersSnapshot -DataDirectory $cfg.DataDirectory -LicenseSeatLimit $cfg.LicenseSeatLimit -DirectoryRdpGroup $cfg.DirectoryRdpGroup
            $rdpSet = Get-PanelRdpMemberSet -DirectoryRdpGroup $cfg.DirectoryRdpGroup
            if (-not (Test-PanelRdpMember -Account $lu -Members $rdpSet) -and $snap.summary.seatsUsed -ge $cfg.LicenseSeatLimit) {
                $result = @{ code = 409; payload = @{ error = "No hay cupos libres ($($snap.summary.seatsUsed)/$($cfg.LicenseSeatLimit)). Da de baja otro usuario primero." } }
                return
            }

            try {
                Set-PanelRdpAccess -Account $lu -Grant $true -DirectoryRdpGroup $cfg.DirectoryRdpGroup
            } catch {
                $result = @{ code = 400; payload = @{ error = $_.Exception.Message } }
                return
            }

            Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $actor -Action "reassign_rdp" -Target $lu.Name
            $result = @{ code = 200; payload = @{ ok = $true; message = "Acceso RDP reasignado a '$($lu.Name)'." } }
        }
        Write-PodeJsonResponse -StatusCode $result.code -Value $result.payload
    }

    Add-PodeRoute -Method Post -Path "/api/users/revoke" -ScriptBlock {
        if ($null -eq $WebEvent.Session.Data -or $WebEvent.Session.Data.Auth -ne $true) {
            Write-PodeJsonResponse -StatusCode 401 -Value @{ error = "Sesión expirada o no iniciada." }
            return
        }
        $sentCsrf = [string]$WebEvent.Request.Headers["X-CSRF-Token"]
        $expCsrf = [string]$WebEvent.Session.Data.CsrfToken
        if ([string]::IsNullOrEmpty($expCsrf) -or -not (ConvertTo-FixedTimeEqual -A ([Text.Encoding]::UTF8.GetBytes($sentCsrf)) -B ([Text.Encoding]::UTF8.GetBytes($expCsrf)))) {
            Write-PodeJsonResponse -StatusCode 403 -Value @{ error = "Token CSRF inválido." }
            return
        }

        $cfg = Get-PodeState -Name "Config"
        $actor = [string]$WebEvent.Session.Data.User
        $userName = ([string]$WebEvent.Data.userName).Trim()

        if (-not (Test-ValidRdpUserName -UserName $userName)) {
            Write-PodeJsonResponse -StatusCode 400 -Value @{ error = "Nombre de usuario inválido." }
            return
        }

        $result = $null
        Lock-PodeObject -ScriptBlock {
            $lu = Get-PanelAccount -Name $userName
            if (-not $lu) {
                $result = @{ code = 404; payload = @{ error = "Usuario no encontrado." } }
                return
            }
            if (Test-IsProtectedAccount -LocalUser $lu) {
                Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $actor -Action "revoke_blocked" -Target $userName -Result "denied" -Detail "Intento sobre cuenta protegida"
                $result = @{ code = 403; payload = @{ error = "Operación bloqueada: no se pueden modificar cuentas administradoras o protegidas." } }
                return
            }

            try {
                Set-PanelRdpAccess -Account $lu -Grant $false -DirectoryRdpGroup $cfg.DirectoryRdpGroup
            } catch {
                $result = @{ code = 409; payload = @{ error = $_.Exception.Message } }
                return
            }
            $closedSessions = @(Invoke-UserSessionLogoff -UserName $lu.Name)

            $detail = "Revocado de RDP (cuenta conservada). Sesiones cerradas: $($closedSessions.Count)"
            Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $actor -Action "revoke_rdp" -Target $lu.Name -Detail $detail
            $result = @{ code = 200; payload = @{ ok = $true; message = "Baja aplicada: '$($lu.Name)' ya no tiene acceso RDP y su cupo quedó libre para reasignar."; closedSessions = $closedSessions } }
        }
        Write-PodeJsonResponse -StatusCode $result.code -Value $result.payload
    }

    Add-PodeRoute -Method Post -Path "/api/users/ban" -ScriptBlock {
        if ($null -eq $WebEvent.Session.Data -or $WebEvent.Session.Data.Auth -ne $true) {
            Write-PodeJsonResponse -StatusCode 401 -Value @{ error = "Sesión expirada o no iniciada." }
            return
        }
        $sentCsrf = [string]$WebEvent.Request.Headers["X-CSRF-Token"]
        $expCsrf = [string]$WebEvent.Session.Data.CsrfToken
        if ([string]::IsNullOrEmpty($expCsrf) -or -not (ConvertTo-FixedTimeEqual -A ([Text.Encoding]::UTF8.GetBytes($sentCsrf)) -B ([Text.Encoding]::UTF8.GetBytes($expCsrf)))) {
            Write-PodeJsonResponse -StatusCode 403 -Value @{ error = "Token CSRF inválido." }
            return
        }

        $cfg = Get-PodeState -Name "Config"
        $actor = [string]$WebEvent.Session.Data.User
        $userName = ([string]$WebEvent.Data.userName).Trim()
        $reason = ([string]$WebEvent.Data.reason).Trim()
        $durationMinutes = 0
        if ($null -ne $WebEvent.Data.durationMinutes) {
            [void][int]::TryParse([string]$WebEvent.Data.durationMinutes, [ref]$durationMinutes)
        }

        if (-not (Test-ValidRdpUserName -UserName $userName)) {
            Write-PodeJsonResponse -StatusCode 400 -Value @{ error = "Nombre de usuario inválido." }
            return
        }
        if ($reason.Length -gt 200) { $reason = $reason.Substring(0, 200) }
        if ([string]::IsNullOrWhiteSpace($reason)) { $reason = "Sin motivo especificado" }

        $result = $null
        Lock-PodeObject -ScriptBlock {
            $lu = Get-PanelAccount -Name $userName
            if (-not $lu) {
                $result = @{ code = 404; payload = @{ error = "Usuario no encontrado." } }
                return
            }
            if (Test-IsProtectedAccount -LocalUser $lu) {
                Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $actor -Action "ban_blocked" -Target $userName -Result "denied" -Detail "Intento sobre cuenta protegida"
                $result = @{ code = 403; payload = @{ error = "Operación bloqueada: no se pueden banear cuentas administradoras o protegidas." } }
                return
            }

            $closedSessions = @(Invoke-UserSessionLogoff -UserName $lu.Name)
            Set-PanelAccountEnabled -Account $lu -Enabled $false

            $nowUtc = (Get-Date).ToUniversalTime()
            $expiresAt = if ($durationMinutes -gt 0) { $nowUtc.AddMinutes($durationMinutes).ToString("o") } else { $null }

            $bans = Read-BanRecords -DataDirectory $cfg.DataDirectory
            $bans[$lu.Name.ToLowerInvariant()] = @{
                userName  = $lu.Name
                reason    = $reason
                bannedAt  = $nowUtc.ToString("o")
                expiresAt = $expiresAt
                bannedBy  = $actor
            }
            Save-BanRecords -DataDirectory $cfg.DataDirectory -Bans $bans

            $detail = "Motivo: $reason | Expira: $(if ($expiresAt) { $expiresAt } else { 'indefinido' }) | Sesiones cerradas: $($closedSessions.Count)"
            Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $actor -Action "ban_user" -Target $lu.Name -Detail $detail
            $result = @{ code = 200; payload = @{ ok = $true; message = "Usuario '$($lu.Name)' baneado y desconectado."; closedSessions = $closedSessions } }
        }
        Write-PodeJsonResponse -StatusCode $result.code -Value $result.payload
    }

    Add-PodeRoute -Method Post -Path "/api/users/unban" -ScriptBlock {
        if ($null -eq $WebEvent.Session.Data -or $WebEvent.Session.Data.Auth -ne $true) {
            Write-PodeJsonResponse -StatusCode 401 -Value @{ error = "Sesión expirada o no iniciada." }
            return
        }
        $sentCsrf = [string]$WebEvent.Request.Headers["X-CSRF-Token"]
        $expCsrf = [string]$WebEvent.Session.Data.CsrfToken
        if ([string]::IsNullOrEmpty($expCsrf) -or -not (ConvertTo-FixedTimeEqual -A ([Text.Encoding]::UTF8.GetBytes($sentCsrf)) -B ([Text.Encoding]::UTF8.GetBytes($expCsrf)))) {
            Write-PodeJsonResponse -StatusCode 403 -Value @{ error = "Token CSRF inválido." }
            return
        }

        $cfg = Get-PodeState -Name "Config"
        $actor = [string]$WebEvent.Session.Data.User
        $userName = ([string]$WebEvent.Data.userName).Trim()

        if (-not (Test-ValidRdpUserName -UserName $userName)) {
            Write-PodeJsonResponse -StatusCode 400 -Value @{ error = "Nombre de usuario inválido." }
            return
        }

        $result = $null
        Lock-PodeObject -ScriptBlock {
            $lu = Get-PanelAccount -Name $userName
            if (-not $lu) {
                $result = @{ code = 404; payload = @{ error = "Usuario no encontrado." } }
                return
            }
            if (Test-IsProtectedAccount -LocalUser $lu) {
                $result = @{ code = 403; payload = @{ error = "Operación bloqueada sobre cuenta protegida." } }
                return
            }

            $rdpSet = Get-PanelRdpMemberSet -DirectoryRdpGroup $cfg.DirectoryRdpGroup
            $hasRdp = Test-PanelRdpMember -Account $lu -Members $rdpSet
            $snap = Get-ManagedUsersSnapshot -DataDirectory $cfg.DataDirectory -LicenseSeatLimit $cfg.LicenseSeatLimit -DirectoryRdpGroup $cfg.DirectoryRdpGroup
            if ($hasRdp -and $snap.summary.seatsUsed -ge $cfg.LicenseSeatLimit) {
                $result = @{ code = 409; payload = @{ error = "No hay cupos libres ($($snap.summary.seatsUsed)/$($cfg.LicenseSeatLimit)) para reactivar a '$($lu.Name)' con acceso RDP. Da de baja otro usuario primero." } }
                return
            }

            Set-PanelAccountEnabled -Account $lu -Enabled $true
            $bans = Read-BanRecords -DataDirectory $cfg.DataDirectory
            $key = $lu.Name.ToLowerInvariant()
            if ($bans.ContainsKey($key)) {
                $bans.Remove($key)
                Save-BanRecords -DataDirectory $cfg.DataDirectory -Bans $bans
            }

            Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $actor -Action "unban_user" -Target $lu.Name
            $result = @{ code = 200; payload = @{ ok = $true; message = "Baneo levantado para '$($lu.Name)'." } }
        }
        Write-PodeJsonResponse -StatusCode $result.code -Value $result.payload
    }

    #endregion

    #region Función 4: Sesiones activas y cierre forzado

    Add-PodeRoute -Method Get -Path "/api/sessions" -ScriptBlock {
        if ($null -eq $WebEvent.Session.Data -or $WebEvent.Session.Data.Auth -ne $true) {
            Write-PodeJsonResponse -StatusCode 401 -Value @{ error = "Sesión expirada o no iniciada." }
            return
        }

        $adminSet = Get-PanelAdminMemberSet
        $all = @(Get-RdpSessionsParsed)
        $visible = @()
        foreach ($s in $all) {
            $lu = Get-PanelAccount -Name $s.userName
            if ($adminSet.ContainsKey($s.userName.ToLowerInvariant()) -or ($lu -and (Test-IsProtectedAccount -LocalUser $lu -AdminSet $adminSet))) {
                continue
            }
            $visible += $s
        }
        Write-PodeJsonResponse -Value @{ sessions = $visible }
    }

    Add-PodeRoute -Method Post -Path "/api/sessions/logoff" -ScriptBlock {
        if ($null -eq $WebEvent.Session.Data -or $WebEvent.Session.Data.Auth -ne $true) {
            Write-PodeJsonResponse -StatusCode 401 -Value @{ error = "Sesión expirada o no iniciada." }
            return
        }
        $sentCsrf = [string]$WebEvent.Request.Headers["X-CSRF-Token"]
        $expCsrf = [string]$WebEvent.Session.Data.CsrfToken
        if ([string]::IsNullOrEmpty($expCsrf) -or -not (ConvertTo-FixedTimeEqual -A ([Text.Encoding]::UTF8.GetBytes($sentCsrf)) -B ([Text.Encoding]::UTF8.GetBytes($expCsrf)))) {
            Write-PodeJsonResponse -StatusCode 403 -Value @{ error = "Token CSRF inválido." }
            return
        }

        $cfg = Get-PodeState -Name "Config"
        $actor = [string]$WebEvent.Session.Data.User
        $sessionId = -1
        if (-not [int]::TryParse([string]$WebEvent.Data.sessionId, [ref]$sessionId) -or $sessionId -le 0) {
            Write-PodeJsonResponse -StatusCode 400 -Value @{ error = "ID de sesión inválido." }
            return
        }

        $result = $null
        Lock-PodeObject -ScriptBlock {
            $sessions = @(Get-RdpSessionsParsed)
            $target = $sessions | Where-Object { $_.sessionId -eq $sessionId } | Select-Object -First 1
            if (-not $target) {
                $result = @{ code = 404; payload = @{ error = "La sesión #$sessionId ya no existe." } }
                return
            }

            $adminSet = Get-PanelAdminMemberSet
            $lu = Get-PanelAccount -Name $target.userName
            if ($adminSet.ContainsKey($target.userName.ToLowerInvariant()) -or ($lu -and (Test-IsProtectedAccount -LocalUser $lu -AdminSet $adminSet))) {
                Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $actor -Action "logoff_blocked" -Target $target.userName -Result "denied" -Detail "SessionId $sessionId protegida"
                $result = @{ code = 403; payload = @{ error = "Operación bloqueada: no se puede cerrar la sesión de un administrador." } }
                return
            }

            & logoff.exe $sessionId 2>$null | Out-Null
            Write-PanelAuditLog -DataDirectory $cfg.DataDirectory -Actor $actor -Action "force_logoff" -Target $target.userName -Detail "SessionId $sessionId"
            $result = @{ code = 200; payload = @{ ok = $true; message = "Sesión #$sessionId de '$($target.userName)' cerrada." } }
        }
        Write-PodeJsonResponse -StatusCode $result.code -Value $result.payload
    }

    #endregion

    #region Historial RDP

    Add-PodeRoute -Method Get -Path "/api/history" -ScriptBlock {
        if ($null -eq $WebEvent.Session.Data -or $WebEvent.Session.Data.Auth -ne $true) {
            Write-PodeJsonResponse -StatusCode 401 -Value @{ error = "Sesión expirada o no iniciada." }
            return
        }
        $userName = [string]$WebEvent.Query["user"]
        $action = [string]$WebEvent.Query["action"]
        $exactText = [string]$WebEvent.Query["exact"]
        $offset = 0
        $limit = 50
        $offsetText = [string]$WebEvent.Query["offset"]
        $limitText = [string]$WebEvent.Query["limit"]
        if ($userName.Length -gt 200 -or ($action -ne "" -and $action -notin @("login", "logout", "disconnect", "reconnect")) -or
            ($exactText -ne "" -and $exactText -notin @("true", "false")) -or
            ($offsetText -ne "" -and (-not [int]::TryParse($offsetText, [ref]$offset) -or $offset -lt 0)) -or
            ($limitText -ne "" -and (-not [int]::TryParse($limitText, [ref]$limit) -or $limit -lt 1 -or $limit -gt 100))) {
            Write-PodeJsonResponse -StatusCode 400 -Value @{ error = "Filtros o paginación del historial inválidos." }
            return
        }
        $exact = $exactText -eq "true"
        $cfg = Get-PodeState -Name "Config"
        try {
            $history = $null
            Lock-PodeObject -ScriptBlock {
                Sync-RdpHistory -DataDirectory $cfg.DataDirectory
                $history = Get-RdpHistory -DataDirectory $cfg.DataDirectory -UserName $userName -Action $action -Offset $offset -Limit $limit -Exact:$exact
            }
            Write-PodeJsonResponse -Value $history
        } catch {
            Write-Warning "No se pudo leer el historial RDP: $($_.Exception.Message)"
            Write-PodeJsonResponse -StatusCode 503 -Value @{ error = "No se pudo leer el historial RDP. Comprueba el registro operativo de TerminalServices y los permisos del panel." }
        }
    }

    #endregion

    #region Función 5: Monitoreo de recursos del servidor

    Add-PodeRoute -Method Get -Path "/api/resources" -ScriptBlock {
        if ($null -eq $WebEvent.Session.Data -or $WebEvent.Session.Data.Auth -ne $true) {
            Write-PodeJsonResponse -StatusCode 401 -Value @{ error = "Sesión expirada o no iniciada." }
            return
        }
        $cfg = Get-PodeState -Name "Config"
        $resources = Get-ServerResourcesSnapshot -DataDirectory $cfg.DataDirectory -LicenseSeatLimit $cfg.LicenseSeatLimit
        Write-PodeJsonResponse -Value $resources
    }

    #endregion
}
} finally {
    if ($browserJob) {
        if ($browserJob.State -eq "Failed") { Receive-Job -Job $browserJob -ErrorAction Continue }
        $browserJob | Remove-Job -Force -ErrorAction SilentlyContinue
    }
}
