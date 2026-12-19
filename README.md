# win2025-rdp-cloudflare-zt

Scripts de PowerShell (idempotentes y compatibles con Windows Server 2016/2019/2022/2025) para configurar **RDP** detrás de **Cloudflare Zero Trust** y **Cloudflare One Client (WARP)**, usando un adaptador **Loopback virtual** con IP privada fija (`10.10.0.5/32`) para que la ruta del túnel no se pierda cuando DHCP cambie las IPs de los adaptadores físicos.

## Scripts incluidos

| Orden | Script | Descripción |
| :---: | :--- | :--- |
| 1 | `scripts/01-Configurar-Loopback-Cloudflare.ps1` | Instala de forma nativa un `Microsoft KM-TEST Loopback Adapter` (sin `devcon.exe`), deshabilita DHCP, asigna IP privada fija sin gateway (`10.10.0.5/32`), métrica alta y desactiva registro DNS/NetBIOS. |
| 2 | `scripts/02-Configurar-RDP-Cloudflare.ps1` | Habilita y endurece RDP (`SecurityLayer = Negotiate/SSL`, NLA, cifrado `High`), detecta sobrescrituras por GPO, cierra el puerto RDP en adaptadores físicos y lo limita a la IP Loopback local. Permite opcionalmente crear un usuario admin o añadir usuarios por SID. |
| 3 | `scripts/03-Crear-Usuario-RDP.ps1` | Crea o actualiza usuarios locales para RDP (sin contraseñas en texto plano). Por defecto aplica mínimo privilegio (`S-1-5-32-555`); con `-AsAdmin` añade también `S-1-5-32-544`. |

## Uso rápido

Ejecutar en **PowerShell como Administrador** (todos soportan `-WhatIf` para simular sin cambios):

```powershell
# 1. Crear y aislar el adaptador Loopback (10.10.0.5/32)
.\scripts\01-Configurar-Loopback-Cloudflare.ps1

# 2. Habilitar y endurecer RDP + firewall local
.\scripts\02-Configurar-RDP-Cloudflare.ps1

# 3. Crear usuario solo RDP (mínimo privilegio) o con permisos de administrador
.\scripts\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp"
.\scripts\03-Crear-Usuario-RDP.ps1 -UserName "soporte-admin" -AsAdmin
```

## Configuración en Cloudflare Zero Trust / Cloudflare One

- **Túnel (`cloudflared` instalado en el propio Windows Server):**
  - En **Networks → Tunnels → tu túnel → Rutas**, configura una ruta **CIDR privado** con **`10.10.0.5/32`** (no uses IPs DHCP dinámicas, ni IPs públicas, ni `100.64.0.0/10` / `100.96.0.0/12`, reservados por Cloudflare WARP).
- **Split Tunnels (Cloudflare One Client / WARP):**
  - En **Team & Resources → Devices → Device profiles → Split Tunnels**:
    - **Modo Include:** añade `10.10.0.5/32`.
    - **Modo Exclude:** verifica que el bloque padre (ej. `10.0.0.0/8`) no esté excluido.
- **Compatibilidad RDP:**
  - `SecurityLayer = 1` (*Negotiate*) o `2` (*SSL*), requerido para Browser-Based RDP (`IronRDP`) y clientes nativos.
  - NLA habilitado (`UserAuthentication = 1`).

## Estructura del repositorio

```text
win2025-rdp-cloudflare-zt/
├── scripts/
│   ├── 01-Configurar-Loopback-Cloudflare.ps1
│   ├── 02-Configurar-RDP-Cloudflare.ps1
│   └── 03-Crear-Usuario-RDP.ps1
├── .gitignore
├── LICENSE
└── README.md
```

## Buenas prácticas de seguridad

Este repositorio es **público**. **No subas** nunca:
- Tokens de túnel de Cloudflare ni API tokens.
- Contraseñas en texto plano.
- IPs públicas reales ni credenciales de usuarios/administradores.
- Archivos locales de configuración (`.env`, `.local.psd1`, `config.yml` con secretos) o logs.

## Licencia

Distribuido bajo la licencia [MIT](LICENSE).
