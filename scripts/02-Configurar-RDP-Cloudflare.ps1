<#
.SYNOPSIS
    Habilita y endurece Escritorio Remoto (RDP) en Windows Server 2025 para
    acceso exclusivo mediante Cloudflare Zero Trust y adaptador Loopback privado.

.DESCRIPTION
    Configura RDP con parámetros compatibles con Cloudflare Zero Trust (Browser-Based RDP /
    IronRDP, Cloudflare One Client / WARP y cloudflared access rdp):
      - Habilita Escritorio Remoto (fDenyTSConnections = 0).
      - Configura SecurityLayer en Negotiate (1) o SSL (2) — evita el modo legacy (0),
        que provoca errores Code 4 / RDCleanPath en el cliente web de Cloudflare.
      - Habilita NLA (UserAuthentication = 1) por defecto y cifrado High (3).
      - Deshabilita las reglas amplias predeterminadas de firewall RDP en los adaptadores
        físicos de la VLAN (evita exposición accidental aunque DHCP cambie la IP).
      - Crea reglas restringidas únicamente para la IP Loopback local (ej. 10.10.0.5) y,
        opcionalmente, para conectores o redes de administración específicas.
      - Añade usuarios/grupos usando el SID S-1-5-32-555 (independiente del idioma del SO).
      - Detecta posibles directivas GPO que podrían sobrescribir la configuración.

    Diseñado para ser idempotente: puede ejecutarse varias veces de forma segura.

.PARAMETER LoopbackIP
    IP privada fija del adaptador Loopback (creado con 01-Configurar-Loopback-Cloudflare.ps1).
    Por defecto: 10.10.0.5. Si se deja vacía (""), solo se asume acceso vía localhost:3389.

.PARAMETER Port
    Puerto TCP de escucha para RDP. Por defecto: 3389.

.PARAMETER Users
    Lista opcional de usuarios o grupos (locales o de dominio) para añadir al grupo
    Remote Desktop Users / Usuarios de escritorio remoto.
    Ejemplo: @("DOMINIO\AdminsTI", "soporte")

.PARAMETER CreateAdminUser
    Nombre opcional de un usuario local nuevo con permisos de Administrador y RDP.
    Si se indica sin -AdminPassword, el script solicitará la contraseña de forma interactiva.
    Se añaden los grupos por SID (S-1-5-32-544 y S-1-5-32-555), independiente del idioma.

.PARAMETER AdminPassword
    Contraseña como SecureString para -CreateAdminUser (opcional; nunca escribas contraseñas
    en texto plano en scripts ni en repositorios públicos).

.PARAMETER PasswordNeverExpires
    Establece que la contraseña de -CreateAdminUser no expire (opcional).

.PARAMETER AllowedConnectorIPs
    Lista opcional de IPs o subredes CIDR adicionales autorizadas a conectar por RDP
    (por ejemplo, si cloudflared corre en otro host de la LAN o para acceso de emergencia).
    Si está vacía, el puerto RDP queda cerrado en los adaptadores físicos de la red.

.PARAMETER SecurityLayer
    1 = Negotiate (recomendado, máxima compatibilidad con Cloudflare), 2 = SSL/TLS.
    Por defecto: 1.

.PARAMETER MinEncryptionLevel
    Nivel mínimo de cifrado RDP (1=Bajo, 2=Compatible con cliente, 3=Alto, 4=FIPS).
    Por defecto: 3.

.PARAMETER DisableNLA
    Deshabilita NLA (UserAuthentication = 0). No recomendado salvo casos específicos
    (por ejemplo, flujos Entra ID que presenten incompatibilidad con clientes web).

.PARAMETER AllowUDP
    Habilita también UDP para las reglas permitidas en -AllowedConnectorIPs.
    (El túnel de Cloudflare Zero Trust usa TCP, por lo que normalmente no hace falta).

.EXAMPLE
    .\02-Configurar-RDP-Cloudflare.ps1 -WhatIf

.EXAMPLE
    .\02-Configurar-RDP-Cloudflare.ps1 -Users "CORP\AdminsTI"

.EXAMPLE
    .\02-Configurar-RDP-Cloudflare.ps1 -CreateAdminUser "soporte-rdp"

.EXAMPLE
    .\02-Configurar-RDP-Cloudflare.ps1 -LoopbackIP "10.10.0.5" -AllowedConnectorIPs "10.0.10.0/24" -Users "soporte"

.NOTES
    Requiere ejecutarse en PowerShell como Administrador en Windows Server 2016/2019/2022/2025.
    Compatible con Windows PowerShell 5.1 y PowerShell 7+.
#>

#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$LoopbackIP = "10.10.0.5",

    [ValidateRange(1, 65535)]
    [int]$Port = 3389,

    [string[]]$Users = @(),

    [string]$CreateAdminUser = "",

    [System.Security.SecureString]$AdminPassword = $null,

    [switch]$PasswordNeverExpires,

    [string[]]$AllowedConnectorIPs = @(),

    [ValidateSet(1, 2)]
    [int]$SecurityLayer = 1,

    [ValidateSet(1, 2, 3, 4)]
    [int]$MinEncryptionLevel = 3,

    [switch]$DisableNLA,

    [switch]$AllowUDP
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

#region Constantes y validación inicial

$tsKey = "HKLM:\System\CurrentControlSet\Control\Terminal Server"
$rdpKey = "HKLM:\System\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"
$policyKey = "HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services"

$loopbackRuleName = "RDP-CF-ZeroTrust-Loopback-TCP"
$allowListTcpRuleName = "RDP-CF-ZeroTrust-AllowList-TCP"
$allowListUdpRuleName = "RDP-CF-ZeroTrust-AllowList-UDP"

$nlaValue = if ($DisableNLA) { 0 } else { 1 }

if (-not [string]::IsNullOrWhiteSpace($LoopbackIP)) {
    [System.Net.IPAddress]$parsedLoopback = $null
    if (-not [System.Net.IPAddress]::TryParse($LoopbackIP, [ref]$parsedLoopback) -or
        $parsedLoopback.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
        throw "La dirección -LoopbackIP '$LoopbackIP' no es una IPv4 válida."
    }

    $localLoopbackMatch = Get-NetIPAddress -AddressFamily IPv4 -IPAddress $LoopbackIP -ErrorAction SilentlyContinue
    if (-not $localLoopbackMatch) {
        Write-Warning "La IP '$LoopbackIP' no está asignada actualmente a ninguna interfaz local. Ejecuta primero 01-Configurar-Loopback-Cloudflare.ps1."
    }
}

function Set-RegistryDWordIfChanged {
    param(
        [string]$Path,
        [string]$Name,
        [int]$DesiredValue
    )

    $existing = Get-ItemProperty -Path $Path -Name $Name -ErrorAction SilentlyContinue
    $currentValue = if ($null -ne $existing) { $existing.$Name } else { $null }

    if ($currentValue -eq $DesiredValue) {
        Write-Host "  OK (sin cambios): $Name = $DesiredValue" -ForegroundColor DarkGray
        return $false
    }

    if ($PSCmdlet.ShouldProcess("$Path\$Name", "Cambiar valor de '$currentValue' a '$DesiredValue'")) {
        Set-ItemProperty -Path $Path -Name $Name -Value $DesiredValue -Type DWord -ErrorAction Stop
        Write-Host "  Actualizado: $Name = $DesiredValue (antes: $currentValue)" -ForegroundColor Green
        return $true
    }

    return $false
}

function Test-RdpLoopbackConnection {
    param(
        [string]$LoopbackIP,
        [int]$Port
    )

    $result = Test-NetConnection -ComputerName $LoopbackIP -Port $Port -WarningAction SilentlyContinue -ErrorAction Continue
    if ($null -ne $result -and $result.TcpTestSucceeded) {
        Write-Host "  Conexión TCP local a ${LoopbackIP}:${Port} correcta." -ForegroundColor Green
        return $true
    }

    Write-Warning "No se pudo conectar a ${LoopbackIP}:${Port} desde este servidor. Revisa la IP del adaptador Loopback, la regla '$loopbackRuleName' y el firewall de Windows. Si cloudflared corre en otro host, prueba también desde ese host y revisa -AllowedConnectorIPs."
    return $false
}

#endregion

#region 1. Comprobar posibles sobrescrituras por GPO

Write-Host "[1/5] Comprobando directivas de grupo (GPO)..." -ForegroundColor Cyan

if (Test-Path -Path $policyKey) {
    $policyChecks = @(
        @{ Name = "fDenyTSConnections"; Expected = 0 },
        @{ Name = "UserAuthentication"; Expected = $nlaValue },
        @{ Name = "SecurityLayer";      Expected = $SecurityLayer },
        @{ Name = "MinEncryptionLevel"; Expected = $MinEncryptionLevel }
    )

    foreach ($check in $policyChecks) {
        $pol = Get-ItemProperty -Path $policyKey -Name $check.Name -ErrorAction SilentlyContinue
        if ($null -ne $pol -and $pol.($check.Name) -ne $check.Expected) {
            Write-Warning "GPO detectada: $($check.Name) = $($pol.($check.Name)) en '$policyKey'. Podría sobrescribir el valor deseado ($($check.Expected)) tras gpupdate."
        }
    }
} else {
    Write-Host "  Sin directivas RDP locales en '$policyKey'." -ForegroundColor DarkGray
}

#endregion

#region 2. Configurar RDP en el registro

Write-Host "[2/5] Configurando parámetros de RDP..." -ForegroundColor Cyan

$needsRestart = $false

$needsRestart = (Set-RegistryDWordIfChanged -Path $tsKey -Name "fDenyTSConnections" -DesiredValue 0) -or $needsRestart
$needsRestart = (Set-RegistryDWordIfChanged -Path $rdpKey -Name "SecurityLayer" -DesiredValue $SecurityLayer) -or $needsRestart
$needsRestart = (Set-RegistryDWordIfChanged -Path $rdpKey -Name "UserAuthentication" -DesiredValue $nlaValue) -or $needsRestart
$needsRestart = (Set-RegistryDWordIfChanged -Path $rdpKey -Name "MinEncryptionLevel" -DesiredValue $MinEncryptionLevel) -or $needsRestart
$needsRestart = (Set-RegistryDWordIfChanged -Path $rdpKey -Name "PortNumber" -DesiredValue $Port) -or $needsRestart

#endregion

#region 3. Configurar Firewall de Windows (cerrado en adaptadores físicos)

Write-Host "[3/5] Configurando reglas de Windows Firewall..." -ForegroundColor Cyan

# Deshabilitar reglas predeterminadas amplias de Escritorio Remoto
foreach ($defaultRuleName in @("RemoteDesktop-UserMode-In-TCP", "RemoteDesktop-UserMode-In-UDP")) {
    $rule = Get-NetFirewallRule -Name $defaultRuleName -ErrorAction SilentlyContinue
    if ($rule) {
        if ($rule.Enabled -eq "True") {
            if ($PSCmdlet.ShouldProcess($defaultRuleName, "Deshabilitar regla amplia predeterminada de RDP")) {
                Disable-NetFirewallRule -Name $defaultRuleName
                Write-Host "  Deshabilitada regla amplia: $defaultRuleName" -ForegroundColor Yellow
            }
        } else {
            Write-Host "  OK (ya deshabilitada): $defaultRuleName" -ForegroundColor DarkGray
        }
    }
}

# Limpiar reglas previas gestionadas por este script para mantener idempotencia
foreach ($managedRule in @($loopbackRuleName, $allowListTcpRuleName, $allowListUdpRuleName)) {
    if (Get-NetFirewallRule -Name $managedRule -ErrorAction SilentlyContinue) {
        if ($PSCmdlet.ShouldProcess($managedRule, "Reemplazar regla gestionada previa")) {
            Remove-NetFirewallRule -Name $managedRule
        }
    }
}

# Regla estricta para tráfico local hacia la IP Loopback (ej. 10.10.0.5)
if (-not [string]::IsNullOrWhiteSpace($LoopbackIP)) {
    if ($PSCmdlet.ShouldProcess($loopbackRuleName, "Permitir TCP $Port solo en local ($LoopbackIP)")) {
        New-NetFirewallRule `
            -Name $loopbackRuleName `
            -DisplayName "RDP Cloudflare Zero Trust (Loopback TCP $Port)" `
            -Description "Permite RDP únicamente hacia la IP Loopback local ($LoopbackIP) desde el propio servidor." `
            -Direction Inbound `
            -Action Allow `
            -Protocol TCP `
            -LocalPort $Port `
            -LocalAddress $LoopbackIP `
            -RemoteAddress @($LoopbackIP, "127.0.0.1") `
            -Profile Any | Out-Null
        Write-Host "  Creada regla local: $loopbackRuleName ($LoopbackIP TCP/$Port)" -ForegroundColor Green
    }
} else {
    Write-Host "  -LoopbackIP vacío: solo se asume acceso local vía localhost:$Port." -ForegroundColor DarkGray
}

# Regla opcional para conectores remotos o subredes de administración explícitas
if ($AllowedConnectorIPs.Count -gt 0) {
    if ($PSCmdlet.ShouldProcess($allowListTcpRuleName, "Permitir TCP $Port desde $($AllowedConnectorIPs -join ', ')")) {
        New-NetFirewallRule `
            -Name $allowListTcpRuleName `
            -DisplayName "RDP Cloudflare Zero Trust (AllowList TCP $Port)" `
            -Description "Permite RDP TCP únicamente desde las IPs/subredes autorizadas." `
            -Direction Inbound `
            -Action Allow `
            -Protocol TCP `
            -LocalPort $Port `
            -RemoteAddress $AllowedConnectorIPs `
            -Profile Any | Out-Null
        Write-Host "  Creada regla AllowList TCP: $($AllowedConnectorIPs -join ', ') -> TCP/$Port" -ForegroundColor Green
    }

    if ($AllowUDP) {
        if ($PSCmdlet.ShouldProcess($allowListUdpRuleName, "Permitir UDP $Port desde $($AllowedConnectorIPs -join ', ')")) {
            New-NetFirewallRule `
                -Name $allowListUdpRuleName `
                -DisplayName "RDP Cloudflare Zero Trust (AllowList UDP $Port)" `
                -Description "Permite RDP UDP únicamente desde las IPs/subredes autorizadas." `
                -Direction Inbound `
                -Action Allow `
                -Protocol UDP `
                -LocalPort $Port `
                -RemoteAddress $AllowedConnectorIPs `
                -Profile Any | Out-Null
            Write-Host "  Creada regla AllowList UDP: $($AllowedConnectorIPs -join ', ') -> UDP/$Port" -ForegroundColor Green
        }
    }
} else {
    Write-Host "  Sin -AllowedConnectorIPs: RDP queda cerrado en los adaptadores físicos de la VLAN." -ForegroundColor Green
}

#endregion

function Add-MemberToGroupBySid {
    param(
        [string]$GroupSid,
        [string]$Member
    )

    $sidObj = New-Object System.Security.Principal.SecurityIdentifier($GroupSid)
    $groupName = $sidObj.Translate([System.Security.Principal.NTAccount]).Value.Split("\")[-1]

    if ($PSCmdlet.ShouldProcess($groupName, "Añadir miembro '$Member'")) {
        try {
            Add-LocalGroupMember -Group $groupName -Member $Member -ErrorAction Stop
            Write-Host "  Añadido a '$groupName': $Member" -ForegroundColor Green
        } catch {
            if ($_.FullyQualifiedErrorId -like "*MemberExists*" -or
                $_.Exception.Message -match "already a member|ya es miembro") {
                Write-Host "  OK (ya era miembro de '$groupName'): $Member" -ForegroundColor DarkGray
            } else {
                throw
            }
        }
    }
}

#region 4. Crear usuario admin opcional y añadir usuarios/grupos por SID (independiente del idioma)

Write-Host "[4/5] Configurando acceso de usuarios RDP..." -ForegroundColor Cyan

if (-not [string]::IsNullOrWhiteSpace($CreateAdminUser)) {
    if ($CreateAdminUser.Length -gt 20 -or $CreateAdminUser -match '["/\\\[\]:;|=,+*?<>@]') {
        throw "El nombre de usuario '$CreateAdminUser' no es válido (máx. 20 caracteres, sin caracteres especiales)."
    }

    $existingAdmin = Get-LocalUser -Name $CreateAdminUser -ErrorAction SilentlyContinue

    if (-not $existingAdmin) {
        if ($PSCmdlet.ShouldProcess($CreateAdminUser, "Crear usuario local administrador para RDP")) {
            $securePwd = $AdminPassword
            if ($null -eq $securePwd) {
                $securePwd = Read-Host -Prompt "Contraseña segura para '$CreateAdminUser'" -AsSecureString
                $secureConfirm = Read-Host -Prompt "Confirma la contraseña para '$CreateAdminUser'" -AsSecureString

                $bstr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($securePwd)
                $bstr2 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($secureConfirm)
                try {
                    $plain1 = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr1)
                    $plain2 = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr2)
                    if ($plain1 -ne $plain2) {
                        throw "Las contraseñas no coinciden."
                    }
                    if ([string]::IsNullOrEmpty($plain1)) {
                        throw "La contraseña no puede estar vacía."
                    }
                } finally {
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr1)
                    [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr2)
                    $plain1 = $null
                    $plain2 = $null
                }
            }

            New-LocalUser `
                -Name $CreateAdminUser `
                -Password $securePwd `
                -FullName $CreateAdminUser `
                -Description "Usuario administrador RDP" `
                -PasswordNeverExpires:$PasswordNeverExpires `
                -ErrorAction Stop | Out-Null

            Write-Host "  Usuario local creado: $CreateAdminUser" -ForegroundColor Green
        }
    } else {
        Write-Host "  OK (el usuario local '$CreateAdminUser' ya existe)." -ForegroundColor DarkGray
        if (-not $existingAdmin.Enabled) {
            if ($PSCmdlet.ShouldProcess($CreateAdminUser, "Habilitar usuario local existente")) {
                Enable-LocalUser -Name $CreateAdminUser
                Write-Host "  Usuario habilitado: $CreateAdminUser" -ForegroundColor Green
            }
        }
        if ($null -ne $AdminPassword) {
            if ($PSCmdlet.ShouldProcess($CreateAdminUser, "Actualizar contraseña del usuario local")) {
                Set-LocalUser -Name $CreateAdminUser -Password $AdminPassword -ErrorAction Stop
                Write-Host "  Contraseña actualizada para: $CreateAdminUser" -ForegroundColor Green
            }
        }
    }

    # S-1-5-32-544 = Administrators / Administradores
    # S-1-5-32-555 = Remote Desktop Users / Usuarios de escritorio remoto
    Add-MemberToGroupBySid -GroupSid "S-1-5-32-544" -Member $CreateAdminUser
    Add-MemberToGroupBySid -GroupSid "S-1-5-32-555" -Member $CreateAdminUser
}

if ($Users.Count -gt 0) {
    foreach ($user in $Users) {
        Add-MemberToGroupBySid -GroupSid "S-1-5-32-555" -Member $user
    }
} elseif ([string]::IsNullOrWhiteSpace($CreateAdminUser)) {
    Write-Host "  No se especificaron usuarios adicionales (usa -CreateAdminUser o -Users si lo necesitas)." -ForegroundColor DarkGray
}

#endregion

#region 5. Servicio TermService y verificación final

Write-Host "[5/5] Verificando servicios y puerto de escucha..." -ForegroundColor Cyan

$termService = Get-Service -Name "TermService"
if ($termService.StartType -ne "Automatic") {
    if ($PSCmdlet.ShouldProcess("TermService", "Establecer StartupType en Automatic")) {
        Set-Service -Name "TermService" -StartupType Automatic
    }
}

if ($needsRestart -or $termService.Status -ne "Running") {
    if ($PSCmdlet.ShouldProcess("TermService", "Reiniciar servicio de Escritorio Remoto")) {
        if ($termService.Status -eq "Running") {
            Write-Warning "Reiniciando TermService para aplicar los cambios de registro (las sesiones RDP activas pueden reconectarse)."
            Restart-Service -Name "TermService" -Force
        } else {
            Start-Service -Name "TermService"
        }
        Start-Sleep -Seconds 2
    }
}

if (-not $WhatIfPreference) {
    $listening = @(Get-NetTCPConnection -State Listen -LocalPort $Port -ErrorAction SilentlyContinue)
    if ($listening.Count -gt 0) {
        Write-Host "  Escucha RDP activa en TCP/$Port." -ForegroundColor Green
    } else {
        Write-Warning "No se detectó escucha activa en TCP/$Port. Revisa el estado del servicio TermService."
    }

    if (-not [string]::IsNullOrWhiteSpace($LoopbackIP)) {
        $null = Test-RdpLoopbackConnection -LoopbackIP $LoopbackIP -Port $Port
    }

    $cfService = Get-Service -Name "cloudflared" -ErrorAction SilentlyContinue
    if ($cfService) {
        if ($cfService.Status -eq "Running") {
            Write-Host "  cloudflared: $($cfService.Status) (StartupType: $($cfService.StartType))" -ForegroundColor Cyan
        } else {
            Write-Warning "El servicio 'cloudflared' no está en ejecución (estado: $($cfService.Status))."
        }
    } else {
        Write-Warning "No se detectó el servicio 'cloudflared' instalado localmente. Si el conector está en otro host, verifica allí el servicio y el acceso a ${LoopbackIP}:${Port}."
    }
}

Write-Host ""
Write-Host "Resumen:" -ForegroundColor Cyan
Write-Host "  Puerto RDP      : TCP/$Port"
Write-Host "  SecurityLayer   : $SecurityLayer ($(if ($SecurityLayer -eq 1) { 'Negotiate' } else { 'SSL/TLS' }))"
Write-Host "  NLA             : $([bool]$nlaValue)"
Write-Host "  Cifrado mínimo  : $MinEncryptionLevel"
if (-not [string]::IsNullOrWhiteSpace($LoopbackIP)) {
    Write-Host "  Destino WARP    : $LoopbackIP`:$Port (ruta CIDR privado $LoopbackIP/32)"
} else {
    Write-Host "  Destino local   : localhost:$Port"
}
if (-not [string]::IsNullOrWhiteSpace($CreateAdminUser)) {
    Write-Host "  Usuario admin   : $CreateAdminUser (Administrators + Remote Desktop Users)"
}
Write-Host "  Firewall físico : Cerrado$(if ($AllowedConnectorIPs.Count -gt 0) { " excepto $($AllowedConnectorIPs -join ', ')" })"

#endregion
