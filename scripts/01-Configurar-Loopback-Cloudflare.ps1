<#
.SYNOPSIS
    Crea y configura un adaptador Loopback virtual con IP privada fija para rutas
    CIDR privado de Cloudflare Zero Trust en Windows Server 2025.

.DESCRIPTION
    Cuando `cloudflared` corre dentro del propio servidor y los adaptadores físicos
    de la VLAN interna obtienen IP por DHCP, una ruta CIDR privado `/32` que apunta
    a la IP física se pierde cada vez que DHCP renueva o cambia la dirección.

    Este script instala (de forma nativa, sin descargar utilidades externas) un
    `Microsoft KM-TEST Loopback Adapter` y le asigna una IP privada RFC1918 fija
    sin puerta de enlace ni registro DNS, inmune a cambios de DHCP.

    Diseñado para ser idempotente: puede ejecutarse varias veces de forma segura.

.PARAMETER AdapterName
    Nombre amigable del adaptador Loopback virtual. Por defecto: CF-ZeroTrust-Loopback.

.PARAMETER IPAddress
    Dirección IPv4 privada fija (RFC1918) para el adaptador Loopback. Por defecto: 10.10.0.5.

.PARAMETER PrefixLength
    Longitud de prefijo de red (por defecto 32 para una ruta de host /32).

.PARAMETER InterfaceMetric
    Métrica de la interfaz IPv4 (alta para evitar que Windows la prefiera para tráfico saliente).
    Por defecto: 254.

.PARAMETER AllowNonPrivateIP
    Permite continuar aunque la IP indicada no esté en un rango RFC1918 (no recomendado).

.EXAMPLE
    .\01-Configurar-Loopback-Cloudflare.ps1

.EXAMPLE
    .\01-Configurar-Loopback-Cloudflare.ps1 -AdapterName "CF-Loopback" -IPAddress "10.10.0.5" -PrefixLength 32

.NOTES
    Requiere ejecutarse en PowerShell como Administrador en Windows Server 2016/2019/2022/2025.
    Compatible con Windows PowerShell 5.1 y PowerShell 7+.
#>

#Requires -RunAsAdministrator
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [ValidateNotNullOrEmpty()]
    [string]$AdapterName = "CF-ZeroTrust-Loopback",

    [ValidateNotNullOrEmpty()]
    [string]$IPAddress = "10.10.0.5",

    [ValidateRange(8, 32)]
    [int]$PrefixLength = 32,

    [ValidateRange(1, 9999)]
    [int]$InterfaceMetric = 254,

    [switch]$AllowNonPrivateIP
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"

#region Funciones auxiliares

function ConvertTo-UInt32IP {
    param([System.Net.IPAddress]$Address)
    $bytes = $Address.GetAddressBytes()
    [Array]::Reverse($bytes)
    return [BitConverter]::ToUInt32($bytes, 0)
}

function Test-IPInCidr {
    param(
        [System.Net.IPAddress]$Address,
        [string]$Cidr
    )
    $parts = $Cidr.Split("/")
    $network = [System.Net.IPAddress]::Parse($parts[0])
    $bits = [int]$parts[1]
    [uint32]$mask = if ($bits -eq 0) {
        0
    } else {
        [uint32]((([uint64][uint32]::MaxValue) -shl (32 - $bits)) -band ([uint64][uint32]::MaxValue))
    }

    $ipVal = ConvertTo-UInt32IP -Address $Address
    $netVal = ConvertTo-UInt32IP -Address $network
    return (($ipVal -band $mask) -eq ($netVal -band $mask))
}

function Install-LoopbackAdapterNative {
    <#
        Instala un "Microsoft KM-TEST Loopback Adapter" usando directamente las APIs
        nativas de Windows (setupapi.dll y newdev.dll) contra %SystemRoot%\inf\netloop.inf.
        No requiere devcon.exe ni acceso a Internet.
    #>
    $csharpSource = @'
using System;
using System.ComponentModel;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;

public static class NativeLoopbackInstaller
{
    private const uint DICD_GENERATE_ID = 0x00000001;
    private const uint SPDRP_HARDWAREID = 0x00000001;
    private const uint DIF_REGISTERDEVICE = 0x00000019;
    private const uint INSTALLFLAG_FORCE = 0x00000001;
    private const string HardwareId = "*MSLOOP";

    private static readonly Guid GuidDevClassNet = new Guid("4d36e972-e325-11ce-bfc1-08002be10318");
    private static readonly IntPtr InvalidHandleValue = new IntPtr(-1);

    [StructLayout(LayoutKind.Sequential)]
    private struct SP_DEVINFO_DATA
    {
        public uint cbSize;
        public Guid ClassGuid;
        public uint DevInst;
        public IntPtr Reserved;
    }

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr SetupDiCreateDeviceInfoList(ref Guid classGuid, IntPtr hwndParent);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetupDiCreateDeviceInfoW(
        IntPtr deviceInfoSet,
        string deviceName,
        ref Guid classGuid,
        string deviceDescription,
        IntPtr hwndParent,
        uint creationFlags,
        ref SP_DEVINFO_DATA deviceInfoData);

    [DllImport("setupapi.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool SetupDiSetDeviceRegistryPropertyW(
        IntPtr deviceInfoSet,
        ref SP_DEVINFO_DATA deviceInfoData,
        uint property,
        byte[] propertyBuffer,
        uint propertyBufferSize);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiCallClassInstaller(
        uint installFunction,
        IntPtr deviceInfoSet,
        ref SP_DEVINFO_DATA deviceInfoData);

    [DllImport("setupapi.dll", SetLastError = true)]
    private static extern bool SetupDiDestroyDeviceInfoList(IntPtr deviceInfoSet);

    [DllImport("newdev.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern bool UpdateDriverForPlugAndPlayDevicesW(
        IntPtr hwndParent,
        string hardwareId,
        string fullInfPath,
        uint installFlags,
        out bool rebootRequired);

    public static bool Install()
    {
        string infPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "inf",
            "netloop.inf");

        if (!File.Exists(infPath))
        {
            throw new FileNotFoundException("No se encontró el archivo INF del adaptador Loopback.", infPath);
        }

        Guid classGuid = GuidDevClassNet;
        IntPtr deviceInfoSet = SetupDiCreateDeviceInfoList(ref classGuid, IntPtr.Zero);
        if (deviceInfoSet == InvalidHandleValue)
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Error en SetupDiCreateDeviceInfoList.");
        }

        try
        {
            SP_DEVINFO_DATA devInfoData = new SP_DEVINFO_DATA();
            devInfoData.cbSize = (uint)Marshal.SizeOf(typeof(SP_DEVINFO_DATA));

            if (!SetupDiCreateDeviceInfoW(
                deviceInfoSet,
                "Net",
                ref classGuid,
                null,
                IntPtr.Zero,
                DICD_GENERATE_ID,
                ref devInfoData))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Error en SetupDiCreateDeviceInfoW.");
            }

            byte[] hwIdBytes = Encoding.Unicode.GetBytes(HardwareId + "\0\0");
            if (!SetupDiSetDeviceRegistryPropertyW(
                deviceInfoSet,
                ref devInfoData,
                SPDRP_HARDWAREID,
                hwIdBytes,
                (uint)hwIdBytes.Length))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Error en SetupDiSetDeviceRegistryPropertyW.");
            }

            if (!SetupDiCallClassInstaller(DIF_REGISTERDEVICE, deviceInfoSet, ref devInfoData))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error(), "Error en SetupDiCallClassInstaller.");
            }
        }
        finally
        {
            SetupDiDestroyDeviceInfoList(deviceInfoSet);
        }

        bool rebootRequired = false;
        if (!UpdateDriverForPlugAndPlayDevicesW(
            IntPtr.Zero,
            HardwareId,
            infPath,
            INSTALLFLAG_FORCE,
            out rebootRequired))
        {
            throw new Win32Exception(Marshal.GetLastWin32Error(), "Error en UpdateDriverForPlugAndPlayDevicesW.");
        }

        return rebootRequired;
    }
}
'@

    if (-not ([System.Management.Automation.PSTypeName]"NativeLoopbackInstaller").Type) {
        Add-Type -TypeDefinition $csharpSource -Language CSharp
    }

    return [NativeLoopbackInstaller]::Install()
}

#endregion

#region 1. Validación de la dirección IP

[System.Net.IPAddress]$parsedIP = $null
if (-not [System.Net.IPAddress]::TryParse($IPAddress, [ref]$parsedIP) -or
    $parsedIP.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetwork) {
    throw "La dirección '$IPAddress' no es una IPv4 válida."
}

# Rangos no válidos o reservados por Cloudflare WARP
$blockedRanges = @(
    @{ Cidr = "0.0.0.0/8";      Reason = "rango de red actual no enrutable" },
    @{ Cidr = "127.0.0.0/8";    Reason = "rango loopback interno de Windows" },
    @{ Cidr = "169.254.0.0/16"; Reason = "rango APIPA / link-local" },
    @{ Cidr = "100.64.0.0/10";  Reason = "rango CGNAT reservado por Cloudflare WARP (incluye 100.96.0.0/12)" },
    @{ Cidr = "224.0.0.0/4";    Reason = "rango multicast" },
    @{ Cidr = "240.0.0.0/4";    Reason = "rango reservado" }
)

foreach ($range in $blockedRanges) {
    if (Test-IPInCidr -Address $parsedIP -Cidr $range.Cidr) {
        throw "La IP '$IPAddress' pertenece a $($range.Cidr) ($($range.Reason)). Elige una IP privada RFC1918 (ej. 10.10.0.5)."
    }
}

$isPrivateRFC1918 = (Test-IPInCidr -Address $parsedIP -Cidr "10.0.0.0/8") -or
                    (Test-IPInCidr -Address $parsedIP -Cidr "172.16.0.0/12") -or
                    (Test-IPInCidr -Address $parsedIP -Cidr "192.168.0.0/16")

if (-not $isPrivateRFC1918) {
    if ($AllowNonPrivateIP) {
        Write-Warning "La IP '$IPAddress' NO está en un rango privado RFC1918. Continuando por -AllowNonPrivateIP."
    } else {
        throw "La IP '$IPAddress' no pertenece a un rango privado RFC1918 (10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16). Evita usar IPs públicas para rutas CIDR privadas."
    }
}

#endregion

#region 2. Localizar o crear el adaptador Loopback

Write-Host "[1/4] Verificando adaptador Loopback '$AdapterName'..." -ForegroundColor Cyan

$adapter = Get-NetAdapter -Name $AdapterName -ErrorAction SilentlyContinue

if (-not $adapter) {
    # Buscar si ya existe un KM-TEST Loopback Adapter con otro nombre
    $existingLoopback = @(Get-NetAdapter | Where-Object {
        $_.InterfaceDescription -like "*KM-TEST Loopback*"
    })

    if ($existingLoopback.Count -gt 0) {
        $adapter = $existingLoopback[0]
        if ($existingLoopback.Count -gt 1) {
            Write-Warning "Se detectaron $($existingLoopback.Count) adaptadores KM-TEST Loopback; se usará '$($adapter.Name)'."
        }
        if ($adapter.Name -ne $AdapterName) {
            if ($PSCmdlet.ShouldProcess($adapter.Name, "Renombrar adaptador a '$AdapterName'")) {
                Rename-NetAdapter -Name $adapter.Name -NewName $AdapterName
                $adapter = Get-NetAdapter -Name $AdapterName
                Write-Host "Adaptador existente renombrado a '$AdapterName'." -ForegroundColor Green
            }
        }
    } else {
        if ($PSCmdlet.ShouldProcess($AdapterName, "Instalar Microsoft KM-TEST Loopback Adapter")) {
            Write-Host "Instalando Microsoft KM-TEST Loopback Adapter de forma nativa..." -ForegroundColor Yellow
            $beforeNames = @(Get-NetAdapter | Select-Object -ExpandProperty Name)
            $rebootRequired = Install-LoopbackAdapterNative

            if ($rebootRequired) {
                Write-Warning "Windows indicó que puede requerir reinicio tras instalar el controlador Loopback."
            }

            # Esperar hasta 15 segundos a que Windows registre la nueva interfaz
            $newAdapter = $null
            for ($i = 0; $i -lt 15; $i++) {
                Start-Sleep -Seconds 1
                $newAdapter = Get-NetAdapter | Where-Object {
                    $_.InterfaceDescription -like "*KM-TEST Loopback*" -and
                    ($beforeNames -notcontains $_.Name)
                } | Select-Object -First 1

                if ($newAdapter) { break }
            }

            if (-not $newAdapter) {
                throw "Se instaló el controlador Loopback, pero la interfaz no apareció tras 15 segundos. Verifica el Administrador de dispositivos o reinicia el servidor."
            }

            Rename-NetAdapter -Name $newAdapter.Name -NewName $AdapterName
            $adapter = Get-NetAdapter -Name $AdapterName
            Write-Host "Adaptador '$AdapterName' creado correctamente." -ForegroundColor Green
        }
    }
} else {
    Write-Host "Adaptador '$AdapterName' ya existe ($($adapter.InterfaceDescription))." -ForegroundColor Green
}

if ($adapter -and $adapter.Status -eq "Disabled") {
    if ($PSCmdlet.ShouldProcess($AdapterName, "Habilitar adaptador")) {
        Enable-NetAdapter -Name $AdapterName -Confirm:$false
        Start-Sleep -Seconds 1
        $adapter = Get-NetAdapter -Name $AdapterName
    }
}

# Verificar conflicto de IP en otros adaptadores
$ipConflict = @(Get-NetIPAddress -AddressFamily IPv4 -IPAddress $IPAddress -ErrorAction SilentlyContinue |
    Where-Object { -not $adapter -or $_.InterfaceIndex -ne $adapter.ifIndex })

if ($ipConflict.Count -gt 0) {
    $conflictNames = ($ipConflict | Select-Object -ExpandProperty InterfaceAlias) -join ", "
    throw "La IP '$IPAddress' ya está asignada a otra interfaz: '$conflictNames'."
}

#endregion

#region 3. Configurar IP fija sin puerta de enlace y aislar DNS/NetBIOS

Write-Host "[2/4] Configurando IP fija $IPAddress/$PrefixLength sin puerta de enlace..." -ForegroundColor Cyan

if ($PSCmdlet.ShouldProcess($AdapterName, "Deshabilitar DHCP y asignar $IPAddress/$PrefixLength (métrica $InterfaceMetric)")) {
    # Deshabilitar DHCP en IPv4
    Set-NetIPInterface -InterfaceAlias $AdapterName -AddressFamily IPv4 -Dhcp Disabled -ErrorAction Stop

    # Eliminar otras direcciones IPv4 previas o gateways residuales en esta interfaz Loopback
    $currentIPs = @(Get-NetIPAddress -InterfaceAlias $AdapterName -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    $hasDesiredIP = $false

    foreach ($ip in $currentIPs) {
        if ($ip.IPAddress -eq $IPAddress -and $ip.PrefixLength -eq $PrefixLength) {
            $hasDesiredIP = $true
        } else {
            Remove-NetIPAddress -InterfaceAlias $AdapterName -IPAddress $ip.IPAddress -Confirm:$false -ErrorAction SilentlyContinue
        }
    }

    # Asegurar que no tenga puerta de enlace predeterminada
    Get-NetRoute -InterfaceAlias $AdapterName -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue |
        Remove-NetRoute -Confirm:$false -ErrorAction SilentlyContinue

    if (-not $hasDesiredIP) {
        New-NetIPAddress `
            -InterfaceAlias $AdapterName `
            -IPAddress $IPAddress `
            -PrefixLength $PrefixLength `
            -ErrorAction Stop | Out-Null
        Write-Host "IP asignada: $IPAddress/$PrefixLength" -ForegroundColor Green
    } else {
        Write-Host "La IP $IPAddress/$PrefixLength ya estaba configurada." -ForegroundColor Green
    }

    # Métrica alta para que no interfiera con el tráfico saliente hacia Internet/Cloudflare
    Set-NetIPInterface `
        -InterfaceAlias $AdapterName `
        -AddressFamily IPv4 `
        -AutomaticMetric Disabled `
        -InterfaceMetric $InterfaceMetric `
        -ErrorAction Stop

    # Evitar que esta IP interna se registre en DNS (útil en entornos Active Directory)
    Set-DnsClient -InterfaceAlias $AdapterName -RegisterThisConnectionsAddress $false -ErrorAction Stop

    # Deshabilitar NetBIOS sobre TCP/IP en el adaptador Loopback (2 = Disable)
    $wmiConfig = Get-CimInstance -ClassName Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex = $($adapter.ifIndex)"
    if ($wmiConfig) {
        $nbResult = Invoke-CimMethod -InputObject $wmiConfig -MethodName SetTcpipNetbios -Arguments @{ TcpipNetbiosOptions = [uint32]2 }
        if ($nbResult.ReturnValue -ne 0 -and $nbResult.ReturnValue -ne 1) {
            Write-Warning "No se pudo deshabilitar NetBIOS (código de retorno: $($nbResult.ReturnValue))."
        }
    }
}

#endregion

#region 4. Verificación y resumen para Cloudflare Zero Trust

Write-Host "[3/4] Verificando configuración..." -ForegroundColor Cyan

if (-not $WhatIfPreference) {
    $configuredIP = Get-NetIPAddress -InterfaceAlias $AdapterName -AddressFamily IPv4 -ErrorAction SilentlyContinue
    if ($configuredIP) {
        Write-Host "  Interfaz : $AdapterName (ifIndex $($adapter.ifIndex))" -ForegroundColor White
        Write-Host "  IP / CIDR: $($configuredIP.IPAddress)/$($configuredIP.PrefixLength)" -ForegroundColor White
        Write-Host "  Métrica  : $InterfaceMetric (sin puerta de enlace)" -ForegroundColor White
    }

    $pingOk = Test-Connection -ComputerName $IPAddress -Count 1 -Quiet -ErrorAction SilentlyContinue
    if ($pingOk) {
        Write-Host "  Estado   : Responde correctamente en local ($IPAddress)." -ForegroundColor Green
    } else {
        Write-Warning "La IP $IPAddress no respondió a ping local (puede estar bloqueado por ICMP en el firewall)."
    }

    $cfService = Get-Service -Name "cloudflared" -ErrorAction SilentlyContinue
    if ($cfService) {
        Write-Host "  cloudflared: $($cfService.Status) (StartupType: $($cfService.StartType))" -ForegroundColor Cyan
    } else {
        Write-Warning "No se detectó el servicio 'cloudflared' instalado en este servidor."
    }
}

Write-Host ""
Write-Host "[4/4] Próximos pasos en Cloudflare Zero Trust / Cloudflare One:" -ForegroundColor Cyan
Write-Host "  1. En Zero Trust -> Networks -> Tunnels -> tu túnel -> Rutas:"
Write-Host "     Reemplaza la ruta anterior por CIDR privado: $IPAddress/$PrefixLength"
Write-Host "  2. En Team & Resources -> Devices -> Device profiles -> Split Tunnels:"
Write-Host "     - Modo Include: añade $IPAddress/$PrefixLength."
Write-Host "     - Modo Exclude: verifica que el bloque padre (ej. 10.0.0.0/8) no esté excluido."
Write-Host "  3. Continúa con el siguiente script para endurecer RDP y firewall."

#endregion
