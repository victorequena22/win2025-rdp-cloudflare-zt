<#
.SYNOPSIS
    Crea (o actualiza) un usuario local con acceso a Escritorio Remoto (RDP)
    en Windows Server 2025.

.DESCRIPTION
    Script independiente y seguro (sin contraseñas en texto plano) para dar de alta
    usuarios RDP locales:
      - Por defecto aplica mínimo privilegio: añade el usuario únicamente al grupo
        Remote Desktop Users / Usuarios de escritorio remoto (SID S-1-5-32-555).
      - Con -AsAdmin también lo añade al grupo Administrators / Administradores
        (SID S-1-5-32-544).
      - Funciona independientemente del idioma del sistema operativo (español o inglés).
      - Si no se pasa -Password, solicita y confirma la contraseña de forma interactiva.
      - Detecta si el equipo es un Controlador de Dominio (AD DC), donde deben usarse
        cuentas de Active Directory (New-ADUser).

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

.EXAMPLE
    .\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp"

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

    [switch]$UpdatePasswordIfExists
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

#endregion

#region 1. Validaciones previas

$domainRole = (Get-CimInstance -ClassName Win32_ComputerSystem).DomainRole
if ($domainRole -in @(4, 5)) {
    throw "Este servidor es un Controlador de Dominio (AD DC). Los usuarios locales no están disponibles; usa New-ADUser y agrégalos al grupo correspondiente en Active Directory."
}

if ($UserName.Length -gt 20 -or $UserName -match '["/\\\[\]:;|=,+*?<>@]') {
    throw "El nombre de usuario '$UserName' no es válido (máx. 20 caracteres, sin caracteres especiales: `" / \ [ ] : ; | = , + * ? < > @)."
}

if ([string]::IsNullOrWhiteSpace($FullName)) {
    $FullName = $UserName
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
