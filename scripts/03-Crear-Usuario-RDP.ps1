<#
.SYNOPSIS
    Crea (o actualiza) un usuario de Active Directory o local con acceso RDP.

.DESCRIPTION
    Script independiente y seguro (sin contraseñas en texto plano) para dar de alta
    usuarios RDP:
      - En un equipo unido al dominio o en un controlador de dominio usa Active
        Directory automáticamente; usa -LocalOnly para forzar una cuenta local.
      - Por defecto aplica mínimo privilegio: añade el usuario únicamente al grupo
        Remote Desktop Users / Usuarios de escritorio remoto (SID S-1-5-32-555).
      - Con -AsAdmin también lo añade al grupo Administrators / Administradores
        local (SID S-1-5-32-544); en Active Directory usa -ADGroup explícitamente.
      - Funciona independientemente del idioma del sistema operativo (español o inglés).
      - Si no se pasa -Password, solicita y confirma la contraseña de forma interactiva.
      - En Active Directory usa el contenedor Users del dominio salvo que se indique
        -OrganizationalUnit; -ADGroup permite indicar grupos de dominio específicos.

    Diseñado para ser idempotente: puede ejecutarse varias veces de forma segura.

.PARAMETER UserName
    Nombre del usuario local (máximo 20 caracteres, sin caracteres especiales).

.PARAMETER Password
    Contraseña como SecureString (opcional). Nunca escribas contraseñas en texto plano
    en scripts ni en repositorios públicos.

.PARAMETER FullName
    Nombre completo del usuario (opcional; por defecto usa -UserName).

.PARAMETER Description
    Descripción de la cuenta local (máximo 48 caracteres, límite de Windows).

.PARAMETER AsAdmin
    Si se especifica, añade también el usuario al grupo Administrators / Administradores.

.PARAMETER PasswordNeverExpires
    Establece que la contraseña no expire (opcional).

.PARAMETER UpdatePasswordIfExists
    Permite cambiar la contraseña de un usuario existente de forma interactiva
    (si pasas -Password, también se actualiza).

.PARAMETER ActiveDirectory
    Fuerza el modo Active Directory; también se selecciona automáticamente si el
    equipo está unido al dominio o es un controlador de dominio.

.PARAMETER LocalOnly
    Fuerza una cuenta local en un servidor miembro; no está disponible en un DC.

.PARAMETER OrganizationalUnit
    DN de la OU o contenedor donde crear usuarios de Active Directory.

.PARAMETER ADGroup
    Grupos de Active Directory a los que agregar la cuenta. Por defecto usa el
    grupo integrado Remote Desktop Users del dominio (SID S-1-5-32-555).

.PARAMETER Server
    Nombre del controlador de dominio que usará el módulo ActiveDirectory.

.EXAMPLE
    .\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp"

.EXAMPLE
    .\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp" -ActiveDirectory -ADGroup "RDP-Usuarios"

.EXAMPLE
    .\03-Crear-Usuario-RDP.ps1 -UserName "soporte-admin" -AsAdmin -FullName "Soporte TI"

.EXAMPLE
    .\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp" -Description "Usuario RDP"

.EXAMPLE
    .\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp" -WhatIf

.NOTES
    Requiere ejecutarse en PowerShell como Administrador en Windows Server 2016/2019/2022/2025.
    Compatible con Windows PowerShell 5.1 y PowerShell 7+.
#>

#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$UserName,

    [System.Security.SecureString]$Password = $null,

    [string]$FullName = "",

    [ValidateLength(0, 48)]
    [string]$Description = "Usuario RDP vía Cloudflare Zero Trust",

    [switch]$AsAdmin,

    [switch]$PasswordNeverExpires,

    [switch]$UpdatePasswordIfExists,

    [switch]$ActiveDirectory,

    [switch]$LocalOnly,

    [string]$OrganizationalUnit,

    [string[]]$ADGroup,

    [string]$Server
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

#region Funciones auxiliares

function Read-ConfirmedSecurePassword {
    param([string]$TargetUser)

    $pwd1 = Read-Host -Prompt "Contraseña segura para '$TargetUser'" -AsSecureString
    $pwd2 = Read-Host -Prompt "Confirma la contraseña para '$TargetUser'" -AsSecureString

    $bstr1 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($pwd1)
    $bstr2 = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($pwd2)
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

    return $pwd1
}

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

    return $groupName
}

function Set-DirectoryRdpUser {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [string]$UserName,
        [string]$FullName,
        [string]$Description,
        [System.Security.SecureString]$Password,
        [bool]$PasswordNeverExpires,
        [bool]$UpdatePasswordIfExists,
        [string]$OrganizationalUnit,
        [string[]]$ADGroup,
        [string]$Server
    )

    $serverOption = @{}
    if (-not [string]::IsNullOrWhiteSpace($Server)) { $serverOption.Server = $Server }
    $domain = if ($serverOption.Count) {
        Get-ADDomain @serverOption -ErrorAction Stop
    } else {
        Get-ADDomain -Current LocalComputer -ErrorAction Stop
    }
    if ([string]::IsNullOrWhiteSpace($domain.DNSRoot)) { throw "No se pudo determinar el dominio DNS de Active Directory." }

    $path = if ([string]::IsNullOrWhiteSpace($OrganizationalUnit)) { $domain.UsersContainer } else { $OrganizationalUnit }
    if ([string]::IsNullOrWhiteSpace($path)) { throw "No se pudo determinar el contenedor de usuarios del dominio. Usa -OrganizationalUnit." }
    if (-not [string]::IsNullOrWhiteSpace($OrganizationalUnit)) {
        $null = Get-ADObject -Identity $OrganizationalUnit @serverOption -ErrorAction Stop
    }

    $groupNames = if ($ADGroup) { @($ADGroup) } else { @("S-1-5-32-555") }
    $groups = @()
    foreach ($group in $groupNames) {
        $groups += Get-ADGroup -Identity $group @serverOption -ErrorAction Stop
    }

    $existing = Get-ADUser -Filter { SamAccountName -eq $UserName } -Properties PasswordNeverExpires @serverOption -ErrorAction Stop
    if ($existing -is [array]) {
        if ($existing.Count -gt 1) { throw "Se encontraron varias cuentas con el nombre '$UserName'." }
        $existing = if ($existing.Count) { $existing[0] } else { $null }
    }
    $identity = if ($existing) { $existing.DistinguishedName } else { $null }

    if (-not $existing) {
        if ($PSCmdlet.ShouldProcess("$UserName@$($domain.DNSRoot)", "Crear usuario de Active Directory")) {
            $securePwd = if ($null -ne $Password) { $Password } else { Read-ConfirmedSecurePassword -TargetUser $UserName }
            $properties = @{
                Name = $UserName
                SamAccountName = $UserName
                UserPrincipalName = "$UserName@$($domain.DNSRoot)"
                AccountPassword = $securePwd
                Enabled = $true
                Path = $path
                DisplayName = $FullName
                Description = $Description
                ErrorAction = "Stop"
            }
            if ($PasswordNeverExpires) { $properties.PasswordNeverExpires = $true }
            New-ADUser @properties @serverOption
            $created = Get-ADUser -Filter { SamAccountName -eq $UserName } @serverOption -ErrorAction Stop
            if (-not $created) { throw "No se pudo recuperar la cuenta '$UserName' después de crearla." }
            $identity = $created.DistinguishedName
            Write-Host "  Usuario de Active Directory creado: $UserName" -ForegroundColor Green
        }
    } else {
        Write-Host "  OK (el usuario de Active Directory '$UserName' ya existe)." -ForegroundColor DarkGray
        if (-not $existing.Enabled -and $PSCmdlet.ShouldProcess($identity, "Habilitar usuario de Active Directory")) {
            Enable-ADAccount -Identity $identity @serverOption -ErrorAction Stop
        }
        if (($null -ne $Password -or $UpdatePasswordIfExists) -and $PSCmdlet.ShouldProcess($identity, "Actualizar contraseña de Active Directory")) {
            $securePwd = if ($null -ne $Password) { $Password } else { Read-ConfirmedSecurePassword -TargetUser $UserName }
            Set-ADAccountPassword -Identity $identity -NewPassword $securePwd -Reset @serverOption -ErrorAction Stop
        }
        if ($PasswordNeverExpires -and -not $existing.PasswordNeverExpires -and $PSCmdlet.ShouldProcess($identity, "Establecer PasswordNeverExpires en Active Directory")) {
            Set-ADUser -Identity $identity -PasswordNeverExpires $true @serverOption -ErrorAction Stop
        }
    }

    foreach ($group in $groups) {
        $alreadyMember = $false
        if ($identity) {
            $members = @(Get-ADGroupMember -Identity $group.DistinguishedName -Recursive @serverOption -ErrorAction Stop)
            $alreadyMember = @($members | Where-Object { $_.DistinguishedName -eq $identity }).Count -gt 0
        }
        if ($alreadyMember) {
            Write-Host "  OK (ya pertenece al grupo '$($group.Name)'): $UserName" -ForegroundColor DarkGray
        } elseif ($PSCmdlet.ShouldProcess($group.Name, "Agregar '$UserName' al grupo de Active Directory")) {
            Add-ADGroupMember -Identity $group.DistinguishedName -Members $identity @serverOption -ErrorAction Stop
            Write-Host "  Añadido a '$($group.Name)': $UserName" -ForegroundColor Green
        }
    }

    Write-Host ""
    Write-Host "Resumen:" -ForegroundColor Cyan
    Write-Host "  Dominio        : $($domain.DNSRoot)"
    Write-Host "  Usuario        : $UserName ($FullName)"
    Write-Host "  Inicio de sesión: $UserName@$($domain.DNSRoot)"
    Write-Host "  Contenedor     : $path"
    Write-Host "  Grupos AD      : $($groups.Name -join ', ')"
}

#endregion

#region 1. Validaciones previas

if ($UserName.Length -gt 20 -or $UserName -match '["/\\\[\]:;|=,+*?<>@]') {
    throw "El nombre de usuario '$UserName' no es válido (máx. 20 caracteres, sin caracteres especiales: `" / \ [ ] : ; | = , + * ? < > @)."
}

if ($ActiveDirectory -and $LocalOnly) { throw "No puedes combinar -ActiveDirectory y -LocalOnly." }
if ($LocalOnly -and ($OrganizationalUnit -or $ADGroup -or $Server)) { throw "-OrganizationalUnit, -ADGroup y -Server solo se usan con Active Directory." }

if ([string]::IsNullOrWhiteSpace($FullName)) {
    $FullName = $UserName
}

$computer = Get-CimInstance -ClassName Win32_ComputerSystem
$isDomainController = $computer.DomainRole -in @(4, 5)
if ($LocalOnly -and $isDomainController) { throw "Un controlador de dominio no admite usuarios locales. Omite -LocalOnly." }
$useActiveDirectory = -not $LocalOnly -and ($ActiveDirectory -or $isDomainController -or $computer.PartOfDomain)

if ($useActiveDirectory) {
    if ($AsAdmin) { throw "En Active Directory, -AsAdmin no concede permisos de administrador local. Usa -ADGroup solo si necesitas un grupo administrativo explícito." }
    if (-not (Get-Module -ListAvailable -Name ActiveDirectory)) {
        throw "El módulo ActiveDirectory no está instalado. En Windows Server instala RSAT-AD-PowerShell (Install-WindowsFeature RSAT-AD-PowerShell) o usa -LocalOnly si es un servidor miembro."
    }
    Import-Module -Name ActiveDirectory -ErrorAction Stop
    Write-Host "[1/3] Verificando usuario de Active Directory '$UserName'..." -ForegroundColor Cyan
    Set-DirectoryRdpUser -UserName $UserName -FullName $FullName -Description $Description -Password $Password `
        -PasswordNeverExpires:$PasswordNeverExpires -UpdatePasswordIfExists:$UpdatePasswordIfExists `
        -OrganizationalUnit $OrganizationalUnit -ADGroup $ADGroup -Server $Server -WhatIf:$WhatIfPreference
    return
}

#endregion

#region 2. Crear o actualizar usuario local

Write-Host "[1/3] Verificando usuario local '$UserName'..." -ForegroundColor Cyan

$existingUser = Get-LocalUser -Name $UserName -ErrorAction SilentlyContinue

if (-not $existingUser) {
    if ($PSCmdlet.ShouldProcess($UserName, "Crear usuario local RDP")) {
        $securePwd = if ($null -ne $Password) { $Password } else { Read-ConfirmedSecurePassword -TargetUser $UserName }

        New-LocalUser `
            -Name $UserName `
            -Password $securePwd `
            -FullName $FullName `
            -Description $Description `
            -PasswordNeverExpires:$PasswordNeverExpires `
            -ErrorAction Stop | Out-Null

        Write-Host "  Usuario local creado: $UserName" -ForegroundColor Green
    }
} else {
    Write-Host "  OK (el usuario local '$UserName' ya existe)." -ForegroundColor DarkGray

    if (-not $existingUser.Enabled) {
        if ($PSCmdlet.ShouldProcess($UserName, "Habilitar usuario local existente")) {
            Enable-LocalUser -Name $UserName
            Write-Host "  Usuario habilitado: $UserName" -ForegroundColor Green
        }
    }

    if ($null -ne $Password -or $UpdatePasswordIfExists) {
        if ($PSCmdlet.ShouldProcess($UserName, "Actualizar contraseña del usuario local")) {
            $newPwd = if ($null -ne $Password) { $Password } else { Read-ConfirmedSecurePassword -TargetUser $UserName }
            Set-LocalUser -Name $UserName -Password $newPwd -ErrorAction Stop
            Write-Host "  Contraseña actualizada para: $UserName" -ForegroundColor Green
        }
    }

    if ($PasswordNeverExpires -and $null -ne $existingUser.PasswordExpires) {
        if ($PSCmdlet.ShouldProcess($UserName, "Establecer PasswordNeverExpires")) {
            Set-LocalUser -Name $UserName -PasswordNeverExpires $true
            Write-Host "  PasswordNeverExpires activado para: $UserName" -ForegroundColor Green
        }
    }
}

#endregion

#region 3. Asignar grupos por SID

Write-Host "[2/3] Asignando permisos de grupo..." -ForegroundColor Cyan

$groupsAssigned = @()
# S-1-5-32-555 = Remote Desktop Users / Usuarios de escritorio remoto
$groupsAssigned += Add-MemberToGroupBySid -GroupSid "S-1-5-32-555" -Member $UserName

if ($AsAdmin) {
    # S-1-5-32-544 = Administrators / Administradores
    $groupsAssigned += Add-MemberToGroupBySid -GroupSid "S-1-5-32-544" -Member $UserName
}

#endregion

#region 4. Verificación informativa de RDP y resumen

Write-Host "[3/3] Verificando estado de RDP..." -ForegroundColor Cyan

$fDeny = Get-ItemProperty -Path "HKLM:\System\CurrentControlSet\Control\Terminal Server" -Name "fDenyTSConnections" -ErrorAction SilentlyContinue
if ($null -ne $fDeny -and $fDeny.fDenyTSConnections -ne 0) {
    Write-Warning "Escritorio Remoto (RDP) está deshabilitado actualmente. Ejecuta 02-Configurar-RDP-Cloudflare.ps1 para habilitarlo."
} else {
    Write-Host "  RDP habilitado en el servidor." -ForegroundColor Green
}

Write-Host ""
Write-Host "Resumen:" -ForegroundColor Cyan
Write-Host "  Usuario        : $UserName ($FullName)"
Write-Host "  Perfil         : $(if ($AsAdmin) { 'Administrador + RDP' } else { 'Solo RDP (mínimo privilegio)' })"
Write-Host "  Grupos         : $($groupsAssigned -join ', ')"
Write-Host "  PasswordNeverE.: $([bool]$PasswordNeverExpires)"

#endregion
