# win2025-rdp-cloudflare-zt

Scripts de PowerShell (en preparación) para configurar **RDP en Windows Server 2025** detrás de **Cloudflare Zero Trust** y **Cloudflare One Client (WARP)**, utilizando un adaptador **Loopback virtual** con IP privada fija (`10.10.0.5/32`) para que la ruta del túnel no se pierda cuando DHCP cambie las IPs de los adaptadores físicos.

## Estado

> **Estructura base inicial.** Los scripts `.ps1` se agregarán próximamente en la carpeta `scripts/`.

## Arquitectura prevista

- **`cloudflared`** instalado en el propio Windows Server 2025 (conexión saliente hacia Cloudflare).
- **Adaptador Loopback virtual** (`Microsoft KM-TEST Loopback Adapter`) sin puerta de enlace, con IP privada RFC1918 fija (por defecto `10.10.0.5/32`), inmune a renovaciones o cambios de DHCP en las NICs físicas.
- **Ruta `CIDR privado` en Cloudflare Zero Trust**: `10.10.0.5/32` apuntando al túnel del servidor.
- **Cloudflare One Client (WARP)**:
  - No uses rangos reservados por Cloudflare (`100.64.0.0/10` / `100.96.0.0/12`) ni IPs públicas como ruta CIDR privada.
  - En **Team & Resources → Devices → Device profiles → Split Tunnels**, asegúrate de que `10.10.0.5/32` esté incluido (en modo *Include*) o que `10.0.0.0/8` no lo excluya (en modo *Exclude*).
- **RDP endurecido**:
  - `SecurityLayer = 1` (*Negotiate*) o `2` (*SSL*), requerido para compatibilidad con Browser-Based RDP (`IronRDP`) y clientes nativos.
  - NLA habilitado (`UserAuthentication = 1`).
  - Reglas de firewall restringidas para evitar exposición en los adaptadores físicos de la VLAN.
- **Watchdog opcional** de reconexión de `cloudflared` (limpieza de caché DNS y reinicio del servicio si un cambio de IP de DHCP deja el túnel sin conectividad).

## Estructura del repositorio

```text
win2025-rdp-cloudflare-zt/
├── scripts/       # Próximos scripts de PowerShell (.ps1)
├── .gitignore
├── LICENSE
└── README.md
```

## Buenas prácticas de seguridad

Este repositorio es **público**. **No subas** nunca:
- Tokens de túnel de Cloudflare ni API tokens.
- IPs públicas reales ni credenciales de usuarios/administradores.
- Archivos locales de configuración (`.env`, `.local.psd1`, `config.yml` con secretos) o logs.

## Licencia

Distribuido bajo la licencia [MIT](LICENSE).
