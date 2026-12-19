<#
.SYNOPSIS
    Instala Pode y prepara la configuración y el certificado del panel RDP.
.DESCRIPTION
    Conserva la configuración existente; use -LicenseSeatLimit para actualizar
    explícitamente los cupos o -ResetOperatorPassword para cambiar la contraseña.
#>

#Requires -RunAsAdministrator
[CmdletBinding()]
param(
    [string]$ConfigPath = (Join-Path -Path $PSScriptRoot -ChildPath "config.json"),
    [string]$ListenAddress = "10.10.0.5",
    [ValidateRange(1, 65535)][int]$Port = 8443,
    [ValidateRange(1, 2147483647)][int]$LicenseSeatLimit = 50,
    [ValidateRange(60, 86400)][int]$SessionTimeoutSeconds = 1800,
    [string]$OperatorUser = "operador-panel",
    [System.Security.SecureString]$Password,
    [switch]$ResetOperatorPassword,
    [switch]$TrustCertificate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

. (Join-Path -Path $PSScriptRoot -ChildPath "lib\RdpHelpers.ps1")

function Get-PanelSecret {
    $bytes = New-Object byte[] 64
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    try { $rng.GetBytes($bytes) } finally { $rng.Dispose() }
    return [Convert]::ToBase64String($bytes)
}

function Set-PanelFilePermissions {
    param([string]$Path)
    $acl = Get-Acl -Path $Path
    $acl.SetAccessRuleProtection($true, $false)
    @($acl.Access) | ForEach-Object { $acl.RemoveAccessRule($_) | Out-Null }
    $inheritance = if (Test-Path -LiteralPath $Path -PathType Container) {
        "ContainerInherit,ObjectInherit"
    } else {
        "None"
    }
    $identity = [System.Security.Principal.SecurityIdentifier]::new("S-1-5-32-544")
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $identity, "FullControl", $inheritance, "None", "Allow"
    )
    $acl.AddAccessRule($rule)
    $identity = [System.Security.Principal.SecurityIdentifier]::new("S-1-5-18")
    $rule = New-Object System.Security.AccessControl.FileSystemAccessRule(
        $identity, "FullControl", $inheritance, "None", "Allow"
    )
    $acl.AddAccessRule($rule)
    Set-Acl -Path $Path -AclObject $acl
}

function Get-PanelCertificate {
    param([string]$Thumbprint, [string]$Address)
    if (-not [string]::IsNullOrWhiteSpace($Thumbprint)) {
        $certificate = Get-Item -LiteralPath "Cert:\LocalMachine\My\$Thumbprint" -ErrorAction SilentlyContinue
        if (-not $certificate -or -not $certificate.HasPrivateKey) {
            throw "El certificado configurado '$Thumbprint' no existe en LocalMachine\My o no tiene clave privada."
        }
        return $certificate
    }
    $ip = $null
    $san = if ($Address -eq "localhost") {
        "DNS=localhost&IPAddress=127.0.0.1"
    } elseif ([System.Net.IPAddress]::TryParse($Address, [ref]$ip) -and $ip.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork) {
        "IPAddress=$Address&DNS=localhost"
    } else {
        throw "ListenAddress debe ser localhost o una dirección IPv4 válida."
    }
    return New-SelfSignedCertificate `
        -Subject "CN=RDP Panel" `
        -TextExtension @("2.5.29.17={text}$san") `
        -CertStoreLocation "Cert:\LocalMachine\My" `
        -KeyAlgorithm RSA -KeyLength 2048 -HashAlgorithm SHA256 `
        -KeyUsage DigitalSignature, KeyEncipherment `
        -Type SSLServerAuthentication `
        -NotAfter (Get-Date).AddYears(1)
}

if (-not (Get-Module -ListAvailable -Name Pode)) {
    Install-Module -Name Pode -Scope AllUsers -Repository PSGallery -Force -ErrorAction Stop
}
Import-Module -Name Pode -ErrorAction Stop

$configDirectory = Split-Path -Path $ConfigPath -Parent
if ([string]::IsNullOrWhiteSpace($configDirectory)) { $configDirectory = $PWD.Path }
if (-not (Test-Path -LiteralPath $configDirectory)) {
    New-Item -ItemType Directory -Path $configDirectory -Force | Out-Null
}

$existing = Test-Path -LiteralPath $ConfigPath
if ($existing) {
    $config = Get-Content -LiteralPath $ConfigPath -Raw -Encoding UTF8 | ConvertFrom-Json
} else {
    $config = Get-Content -LiteralPath (Join-Path -Path $PSScriptRoot -ChildPath "config.example.json") -Raw -Encoding UTF8 | ConvertFrom-Json
    $config.ListenAddress = $ListenAddress
    $config.Port = $Port
    $config.LicenseSeatLimit = $LicenseSeatLimit
    $config.SessionTimeoutSeconds = $SessionTimeoutSeconds
    $config.OperatorUser = $OperatorUser
}

if ($PSBoundParameters.ContainsKey("OperatorUser") -and $existing -and $ResetOperatorPassword) {
    $config.OperatorUser = $OperatorUser
}
if ($existing -and $PSBoundParameters.ContainsKey("LicenseSeatLimit")) {
    $config.LicenseSeatLimit = $LicenseSeatLimit
}
if ([string]::IsNullOrWhiteSpace([string]$config.OperatorUser)) { throw "OperatorUser no puede estar vacío." }
if ($config.ListenAddress -in @("0.0.0.0", "*")) { throw "El panel no puede escuchar en todas las interfaces." }

if (-not $existing -or $ResetOperatorPassword -or [string]$config.PasswordHash -like "REPLACE_*" -or [string]$config.PasswordSalt -like "REPLACE_*") {
    if (-not $Password) {
        $Password = Read-Host -Prompt "Contraseña del operador del panel" -AsSecureString
        $confirmation = Read-Host -Prompt "Confirma la contraseña" -AsSecureString
        $bstr = [IntPtr]::Zero
        $confirmBstr = [IntPtr]::Zero
        try {
            $bstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($Password)
            $confirmBstr = [System.Runtime.InteropServices.Marshal]::SecureStringToBSTR($confirmation)
            $plain = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($bstr)
            $confirmPlain = [System.Runtime.InteropServices.Marshal]::PtrToStringBSTR($confirmBstr)
            if ($plain -cne $confirmPlain) { throw "Las contraseñas no coinciden." }
        } finally {
            if ($bstr -ne [IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }
            if ($confirmBstr -ne [IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::ZeroFreeBSTR($confirmBstr) }
            $plain = $null
            $confirmPlain = $null
        }
    }
    if ($null -eq $Password -or $Password.Length -lt 8) { throw "La contraseña del operador debe tener al menos 8 caracteres." }
    $hash = New-OperatorPasswordHash -Password $Password -Iterations 100000
    $config.PasswordSalt = $hash.Salt
    $config.PasswordHash = $hash.Hash
    $config.PasswordIterations = $hash.Iterations
}

if ([string]$config.SessionSecret -like "REPLACE_*" -or [string]::IsNullOrWhiteSpace([string]$config.SessionSecret)) {
    $config.SessionSecret = Get-PanelSecret
}
if ([string]::IsNullOrWhiteSpace([string]$config.DataDirectory)) { $config.DataDirectory = "./data" }
$dataDirectory = if ([System.IO.Path]::IsPathRooted([string]$config.DataDirectory)) {
    [string]$config.DataDirectory
} else {
    [System.IO.Path]::GetFullPath((Join-Path -Path $PSScriptRoot -ChildPath $config.DataDirectory))
}
$createdDataDirectory = -not (Test-Path -LiteralPath $dataDirectory)
if ($createdDataDirectory) {
    New-Item -ItemType Directory -Path $dataDirectory -Force | Out-Null
}
$defaultDataDirectory = Join-Path -Path $PSScriptRoot -ChildPath "data"
if ($createdDataDirectory -or ($dataDirectory -eq $defaultDataDirectory -and -not (Get-Acl -LiteralPath $dataDirectory).AreAccessRulesProtected)) {
    Set-PanelFilePermissions -Path $dataDirectory
}

$certificate = Get-PanelCertificate -Thumbprint ([string]$config.CertificateThumbprint) -Address ([string]$config.ListenAddress)
$config.CertificateThumbprint = $certificate.Thumbprint
$certDirectory = Join-Path -Path $PSScriptRoot -ChildPath "certs"
if (-not (Test-Path -LiteralPath $certDirectory)) { New-Item -ItemType Directory -Path $certDirectory -Force | Out-Null }
$publicCert = Join-Path -Path $certDirectory -ChildPath "rdp-panel.cer"
Export-Certificate -Cert $certificate -FilePath $publicCert -Force | Out-Null
if ($TrustCertificate) {
    $rootPath = "Cert:\LocalMachine\Root\$($certificate.Thumbprint)"
    if (-not (Test-Path -LiteralPath $rootPath)) {
        Import-Certificate -FilePath $publicCert -CertStoreLocation "Cert:\LocalMachine\Root" | Out-Null
    }
}

$json = $config | ConvertTo-Json -Depth 10
$temporary = Join-Path -Path $configDirectory -ChildPath ("config-{0}.tmp" -f [Guid]::NewGuid())
try {
    Set-Content -LiteralPath $temporary -Value $json -Encoding UTF8 -ErrorAction Stop
    Set-PanelFilePermissions -Path $temporary
    Move-Item -LiteralPath $temporary -Destination $ConfigPath -Force
} finally {
    if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
}

Write-Host "Panel preparado. Configuración: $ConfigPath"
Write-Host "Certificado público: $publicCert (no contiene la clave privada)."
if (-not $TrustCertificate) {
    Write-Host "Si el navegador no confía en el certificado, importa ese archivo .cer en Autoridades raíz de confianza del equipo cliente."
}
Write-Host "Inicia el panel con: .\web-panel\Start-Panel.ps1"
