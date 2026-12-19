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

Para personalizar la descripción de la cuenta, usa `-Description "Usuario RDP"`.
`New-LocalUser` admite como máximo **48 caracteres**; el script valida ese límite
antes de crear la cuenta. Si aparece el error `ParameterArgumentValidationError`
en `-Description`, comprueba la versión del script que estás ejecutando y que la
descripción no supere 48 caracteres. La ruta mostrada en el error indica el archivo
que se ejecutó; si estás en `scripts`, usa `.\03-Crear-Usuario-RDP.ps1`.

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

## Panel web RDP

El panel permite gestionar usuarios no administradores, ver sesiones y monitorear el servidor. Ejecuta la instalación una vez desde la raíz del repositorio en **PowerShell como Administrador**:

```powershell
.\web-panel\Install-Panel.ps1 -TrustCertificate
.\web-panel\Start-Panel.ps1
```

Si ya estás dentro de `web-panel` (el prompt termina en `winRDP\web-panel>`), ejecuta `.\Install-Panel.ps1 -TrustCertificate` y después `.\Start-Panel.ps1`. No repitas `.\web-panel\` desde esa carpeta.

La instalación solicita una contraseña para el operador (por defecto `operador-panel`), instala **Pode** si falta y genera `web-panel/config.json` y un certificado TLS autofirmado. `-TrustCertificate` confía en ese certificado en el servidor local; si abres el panel desde otro equipo, importa `web-panel/certs/rdp-panel.cer` en las **Autoridades de certificación raíz de confianza** de ese equipo. No copies la clave privada. Para cambiar la contraseña sin perder la configuración, ejecuta `.\web-panel\Install-Panel.ps1 -ResetOperatorPassword`.

El panel usa **50 cupos** por defecto. Si ya tienes una instalación con `25`, ejecuta `.\web-panel\Install-Panel.ps1 -LicenseSeatLimit 50` y reinicia el panel. Este límite controla la asignación de cuentas RDP en el panel; no instala licencias RDS CAL ni permite automáticamente 50 sesiones simultáneas.

Al iniciar se abre `https://10.10.0.5:8443/` automáticamente. Usa `.\web-panel\Start-Panel.ps1 -NoBrowser` si no quieres abrirlo o si ejecutas el panel sin sesión gráfica. En otros equipos, conecta primero **Cloudflare One Client (WARP)** y comprueba que la ruta privada incluya `10.10.0.5/32`. El panel solo escucha en la IP configurada, no en todas las interfaces.

La interfaz muestra el último acceso de la cuenta local y la hora de las sesiones abiertas o desconectadas; **no** es un historial completo de conexiones RDP cerradas. La auditoría de las acciones del panel se guarda en `web-panel/data/audit.jsonl`.

## Estructura del repositorio

```text
win2025-rdp-cloudflare-zt/
├── scripts/
│   ├── 01-Configurar-Loopback-Cloudflare.ps1
│   ├── 02-Configurar-RDP-Cloudflare.ps1
│   └── 03-Crear-Usuario-RDP.ps1
├── web-panel/
│   ├── Install-Panel.ps1
│   ├── Start-Panel.ps1
│   ├── config.example.json
│   ├── lib/RdpHelpers.ps1
│   └── public/ (index.html, styles.css, app.js)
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
