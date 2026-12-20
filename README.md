# win2025-rdp-cloudflare-zt

Scripts de PowerShell para configurar **RDP** detrás de **Cloudflare Zero Trust** y **Cloudflare One Client (WARP)**, y un panel web para administrar usuarios, sesiones e historial RDP. El servidor usa un adaptador **Loopback virtual** con IP privada fija (`10.10.0.5/32`) para que la ruta del túnel no dependa de las IPs DHCP de los adaptadores físicos.

## Contenido

- [Requisitos](#requisitos)
- [Inicio rápido](#inicio-rápido)
- [Scripts y parámetros](#scripts-y-parámetros)
- [Configuración en Cloudflare](#configuración-en-cloudflare)
- [Panel web RDP](#panel-web-rdp)
- [Configuración del panel](#configuración-del-panel)
- [Inicio automático y administración de la tarea](#inicio-automático-y-administración-de-la-tarea)
- [Funciones del panel](#funciones-del-panel)
- [Historial RDP y archivos de datos](#historial-rdp-y-archivos-de-datos)
- [API del panel](#api-del-panel)
- [Solución de problemas](#solución-de-problemas)
- [Pruebas](#pruebas)
- [Estructura del repositorio](#estructura-del-repositorio)
- [Buenas prácticas de seguridad](#buenas-prácticas-de-seguridad)
- [Licencia](#licencia)

## Requisitos

- Windows Server **2016, 2019, 2022 o 2025** y PowerShell ejecutado **como administrador**.
- Windows PowerShell **5.1** o PowerShell **7+**. En los ejemplos se usa `.\` desde la raíz del repositorio; si estás dentro de `scripts` o `web-panel`, omite ese prefijo de carpeta.
- Acceso de administración local para modificar red, firewall, RDP y grupos. Para Active Directory se necesita el módulo `ActiveDirectory` y permisos para crear usuarios y modificar los grupos indicados.
- Para el panel: el módulo **Pode** (el instalador lo instala desde **PSGallery** para todos los usuarios si falta) y acceso al certificado TLS del servidor. La primera instalación necesita conexión a PSGallery si Pode no está disponible.
- Cloudflare Zero Trust / WARP y un túnel configurado para el acceso remoto privado. Los scripts no instalan `cloudflared`, no crean el túnel ni configuran las políticas de Cloudflare.
- Una ubicación permanente y accesible por `SYSTEM` para el repositorio si usas la tarea de inicio automático; no la muevas después de registrarla sin volver a ejecutar el instalador.

## Inicio rápido

Desde la raíz del repositorio, abre PowerShell como administrador:

```powershell
# 1. Crear y aislar el adaptador Loopback (10.10.0.5/32)
.\scripts\01-Configurar-Loopback-Cloudflare.ps1

# 2. Habilitar y endurecer RDP y el firewall local
.\scripts\02-Configurar-RDP-Cloudflare.ps1

# 3. Crear un usuario con acceso RDP, sin privilegios de administrador
.\scripts\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp"

# 4. Instalar el panel, confiar en su certificado local y arrancarlo ahora
.\web-panel\Install-Panel.ps1 -TrustCertificate -StartNow
```

Abre `https://10.10.0.5:8443/` desde el servidor o desde un equipo conectado a WARP con la ruta privada configurada. El usuario del panel por defecto es `operador-panel`; su contraseña la defines al instalar y no es la de la cuenta RDP creada por el script. La tarea de Windows se registra por defecto; `-StartNow` además inicia el panel inmediatamente.

Los tres scripts de `scripts/` admiten `-WhatIf`. El instalador y el iniciador del panel no lo admiten.

```powershell
.\scripts\01-Configurar-Loopback-Cloudflare.ps1 -WhatIf
.\scripts\02-Configurar-RDP-Cloudflare.ps1 -WhatIf
.\scripts\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp" -WhatIf
```

## Scripts y parámetros

Los tres scripts son idempotentes: puedes repetirlos para aplicar o verificar la configuración. Los cambios de RDP pueden reiniciar `TermService` y reconectar sesiones activas; planifica la ejecución si hay usuarios conectados.

### 1. Adaptador Loopback

Script: [01-Configurar-Loopback-Cloudflare.ps1](scripts/01-Configurar-Loopback-Cloudflare.ps1).

Instala nativamente un `Microsoft KM-TEST Loopback Adapter` sin `devcon.exe` ni descarga externa. Deshabilita DHCP en ese adaptador, asigna la IP fija, evita puertas de enlace, configura una métrica alta y desactiva el registro DNS y NetBIOS. No modifica las IPs de los adaptadores físicos.

| Parámetro | Valor por defecto | Descripción |
| --- | --- | --- |
| `-AdapterName` | `CF-ZeroTrust-Loopback` | Nombre del adaptador. |
| `-IPAddress` | `10.10.0.5` | IPv4 privada fija; se rechaza si ya está en otra interfaz. |
| `-PrefixLength` | `32` | Prefijo de la dirección; usa `/32` para una ruta de host. |
| `-InterfaceMetric` | `254` | Métrica alta para no interferir con el tráfico saliente. |
| `-AllowNonPrivateIP` | No habilitado | Permite una IP fuera de RFC1918; no recomendado. |

```powershell
.\scripts\01-Configurar-Loopback-Cloudflare.ps1 -AdapterName "CF-Loopback" -IPAddress "10.10.0.5" -PrefixLength 32
Get-NetIPAddress -InterfaceAlias "CF-ZeroTrust-Loopback" -AddressFamily IPv4
```

### 2. RDP y firewall

Script: [02-Configurar-RDP-Cloudflare.ps1](scripts/02-Configurar-RDP-Cloudflare.ps1).

Habilita Escritorio Remoto, configura `SecurityLayer`, NLA y cifrado, detecta posibles sobrescrituras por GPO, deshabilita las reglas amplias predeterminadas de RDP y crea reglas gestionadas para la IP Loopback y, opcionalmente, conectores o redes explícitas. El servicio `TermService` se configura en automático.

| Parámetro | Valor por defecto | Descripción |
| --- | --- | --- |
| `-LoopbackIP` | `10.10.0.5` | IP local para la regla Loopback; `""` omite esa regla y asume acceso por `localhost`. |
| `-Port` | `3389` | Puerto TCP de RDP. |
| `-Users` | Vacío | Usuarios o grupos locales/de dominio a añadir al grupo RDP. |
| `-CreateAdminUser` | Vacío | Crea un usuario local y lo añade a Administradores y RDP; solicita contraseña si no se indica. |
| `-AdminPassword` | Vacío | Contraseña de `-CreateAdminUser` como `SecureString`. |
| `-PasswordNeverExpires` | No habilitado | Evita que expire la contraseña del usuario administrador creado. |
| `-AllowedConnectorIPs` | Vacío | IPs o subredes CIDR autorizadas a conectar desde otro host. |
| `-SecurityLayer` | `1` | `1` = Negotiate (recomendado); `2` = SSL/TLS. |
| `-MinEncryptionLevel` | `3` | `1` = Bajo, `2` = Compatible con cliente, `3` = Alto, `4` = FIPS. |
| `-DisableNLA` | No habilitado | Deshabilita NLA; no recomendado salvo necesidad específica. |
| `-AllowUDP` | No habilitado | Habilita UDP en la lista permitida; el túnel de Cloudflare usa TCP. |

Sin `-AllowedConnectorIPs`, las reglas predeterminadas amplias quedan deshabilitadas y solo se permite TCP desde el propio servidor hacia la IP Loopback (`10.10.0.5` y `127.0.0.1`). Si `cloudflared` corre en otro host, añade la IP/subred del conector explícitamente y verifica la conectividad desde allí. Las reglas que crea este script son `RDP-CF-ZeroTrust-Loopback-TCP`, `RDP-CF-ZeroTrust-AllowList-TCP` y, si se solicita, `RDP-CF-ZeroTrust-AllowList-UDP`. Al repetir el script se reemplazan las reglas gestionadas: vuelve a pasar los conectores permitidos y `-AllowUDP` si los necesitas.

```powershell
.\scripts\02-Configurar-RDP-Cloudflare.ps1 -Users "CORP\AdminsTI"
.\scripts\02-Configurar-RDP-Cloudflare.ps1 -CreateAdminUser "soporte-rdp"
.\scripts\02-Configurar-RDP-Cloudflare.ps1 -AllowedConnectorIPs "10.0.10.0/24"
Get-Service TermService
Test-NetConnection -ComputerName 10.10.0.5 -Port 3389
```

### 3. Usuarios RDP

Script: [03-Crear-Usuario-RDP.ps1](scripts/03-Crear-Usuario-RDP.ps1).

Crea o actualiza una cuenta y le concede acceso RDP. En un equipo unido al dominio o en un controlador de dominio usa **Active Directory** automáticamente; en un grupo de trabajo crea una cuenta local. `-LocalOnly` fuerza una cuenta local en un servidor miembro; no está disponible en un controlador de dominio.

| Parámetro | Valor por defecto | Descripción |
| --- | --- | --- |
| `-UserName` | Obligatorio | Máximo 20 caracteres; no admite los caracteres especiales de Windows para cuentas. |
| `-Password` | Interactiva | `SecureString`; se solicita y confirma cuando hace falta. |
| `-FullName` | `-UserName` | Nombre completo visible. |
| `-Description` | `Usuario RDP vía Cloudflare Zero Trust` | Descripción de la cuenta; el script limita el valor a 48 caracteres. |
| `-AsAdmin` | No habilitado | En modo local añade también `S-1-5-32-544` (Administradores). |
| `-PasswordNeverExpires` | No habilitado | Configura la contraseña para que no expire. |
| `-UpdatePasswordIfExists` | No habilitado | Permite cambiar una contraseña existente; también se actualiza si pasas `-Password`. |
| `-ActiveDirectory` | Automático según el equipo | Fuerza el modo Active Directory. |
| `-LocalOnly` | No habilitado | Fuerza el modo local en un servidor miembro. |
| `-OrganizationalUnit` | Contenedor `Users` del dominio | DN de una OU o contenedor existente. |
| `-ADGroup` | `S-1-5-32-555` | Grupos de AD; se pueden indicar varios. |
| `-Server` | DC local | Nombre del controlador de dominio para el módulo `ActiveDirectory`. |

El mínimo privilegio local es el grupo `Remote Desktop Users` (`S-1-5-32-555`). `-AsAdmin` solo aplica a cuentas locales; en Active Directory, `-ADGroup` permite indicar grupos explícitos si necesitas otros permisos. El script no elimina membresías anteriores. Para conceder acceso en otros servidores miembros, asegúrate de que el grupo de dominio esté autorizado por GPO o sea miembro del grupo local `Remote Desktop Users` del servidor destino.

```powershell
.\scripts\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp" -Description "Usuario RDP"
.\scripts\03-Crear-Usuario-RDP.ps1 -UserName "soporte-admin" -AsAdmin -FullName "Soporte TI"
.\scripts\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp" -UpdatePasswordIfExists
.\scripts\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp" -ActiveDirectory
.\scripts\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp" -OrganizationalUnit "OU=RDP,DC=ejemplo,DC=local" -ADGroup "RDP-Usuarios"
.\scripts\03-Crear-Usuario-RDP.ps1 -UserName "operador-local" -LocalOnly
```

Para pasar contraseñas sin escribirlas en el historial de comandos ni en archivos:

```powershell
$password = Read-Host "Contraseña RDP" -AsSecureString
.\scripts\03-Crear-Usuario-RDP.ps1 -UserName "operador-rdp" -Password $password
```

El módulo de AD puede instalarse en Windows Server con `Install-WindowsFeature RSAT-AD-PowerShell`. Si aparece `ParameterArgumentValidationError` en `-Description`, comprueba que no supere 48 caracteres y que estés usando la versión correcta del script; desde la carpeta `scripts`, el comando es `.\03-Crear-Usuario-RDP.ps1`.

## Configuración en Cloudflare

### Túnel y ruta privada

1. En **Networks → Tunnels → tu túnel → Rutas**, configura el CIDR privado **`10.10.0.5/32`**.
2. Si `cloudflared` está en el propio servidor, configura el destino RDP como `10.10.0.5:3389` en la aplicación o flujo que uses. Si está en otro host, usa ese host como conector y permite su IP en `-AllowedConnectorIPs`.
3. No uses la IP DHCP dinámica de un adaptador físico, una IP pública, ni los rangos `100.64.0.0/10` / `100.96.0.0/12` reservados por WARP.

### Split Tunnels y compatibilidad

- En **Team & Resources → Devices → Device profiles → Split Tunnels**, modo **Include**: añade `10.10.0.5/32`.
- En modo **Exclude**: comprueba que el bloque padre (por ejemplo `10.0.0.0/8`) no esté excluido.
- En RDP usa `SecurityLayer = 1` (*Negotiate*) o `2` (*SSL/TLS*) para Browser-Based RDP (`IronRDP`) y clientes nativos. Mantén NLA habilitado (`UserAuthentication = 1`), salvo una necesidad específica.
- El panel usa `https://10.10.0.5:8443/`. El script de RDP no crea reglas de firewall para `8443`: comprueba que la configuración de firewall y las políticas de red permitan el acceso privado previsto si lo abres desde otro equipo. No publiques ese puerto en Internet.

## Panel web RDP

El panel usa **PowerShell + Pode**, sirve archivos estáticos locales y escucha exclusivamente por **HTTPS** en la IP configurada, nunca en `0.0.0.0` ni `*`. En un equipo unido al dominio o un controlador de dominio gestiona cuentas de **Active Directory**; en un grupo de trabajo gestiona cuentas locales. No muestra cuentas administradoras o protegidas. Su historial RDP también puede mostrar eventos de administradores.

### Instalar o reinstalar

Desde la raíz del repositorio, en PowerShell como administrador:

```powershell
.\web-panel\Install-Panel.ps1 -TrustCertificate -StartNow
```

Si ya estás dentro de `web-panel`, usa `.\Install-Panel.ps1 -TrustCertificate -StartNow`. No repitas `.\web-panel\` desde esa carpeta.

El instalador:

1. Instala Pode desde PSGallery para todos los usuarios si falta.
2. Genera `web-panel/config.json` al instalar por primera vez y solicita la contraseña del operador (por defecto `operador-panel`).
3. Genera un certificado TLS autofirmado de un año en `Cert:\LocalMachine\My` y exporta la parte pública a `web-panel/certs/rdp-panel.cer`. Si existe un `CertificateThumbprint` configurado, lo reutiliza y comprueba que tenga clave privada.
4. Restringe la configuración y el directorio de datos predeterminado a administradores y `SYSTEM`.
5. Registra o actualiza la tarea `RDP-WebPanel` para iniciar el panel al arrancar Windows.

Las configuraciones existentes se conservan. Para modificar cupos, usa `-LicenseSeatLimit`; para cambiar la contraseña del operador, usa `-ResetOperatorPassword`. Si ya instalaste el panel, vuelve a ejecutar el instalador para activar el inicio automático; no necesitas volver a definir la contraseña.

```powershell
.\web-panel\Install-Panel.ps1 -ResetOperatorPassword
.\web-panel\Install-Panel.ps1 -ResetOperatorPassword -OperatorUser "nuevo-operador"
.\web-panel\Install-Panel.ps1 -LicenseSeatLimit 50
```

`-TrustCertificate` confía en el certificado en el **almacén raíz del servidor local**. Si lo abres desde otro equipo, importa únicamente `web-panel/certs/rdp-panel.cer` en sus **Autoridades de certificación raíz de confianza**. No copies ni subas la clave privada. El certificado generado contiene la IP de escucha y `localhost`; si configuras otro nombre DNS, usa un certificado adecuado y configura su huella.

### Iniciar manualmente

```powershell
.\web-panel\Start-Panel.ps1
.\web-panel\Start-Panel.ps1 -NoBrowser
.\web-panel\Start-Panel.ps1 -ConfigPath "C:\RDPPanel\config.json" -NoBrowser
```

El inicio manual abre `https://10.10.0.5:8443/` automáticamente; `-NoBrowser` lo evita. Usa `Ctrl+C` para detener el proceso manual. No ejecutes manualmente el panel mientras la tarea esté activa: ambos intentarían escuchar en el mismo puerto.

## Configuración del panel

La plantilla es [config.example.json](web-panel/config.example.json). La configuración real se genera en `web-panel/config.json` y está excluida de Git.

| Campo / parámetro | Predeterminado | Descripción |
| --- | --- | --- |
| `ListenAddress` / `-ListenAddress` | `10.10.0.5` | IPv4 local o `localhost`; no se permite escuchar en todas las interfaces. |
| `Port` / `-Port` | `8443` | Puerto HTTPS, de 1 a 65535. |
| `LicenseSeatLimit` / `-LicenseSeatLimit` | `50` | Cupos de cuentas RDP gestionadas; no equivale a licencias RDS CAL ni a sesiones simultáneas. |
| `SessionTimeoutSeconds` / `-SessionTimeoutSeconds` | `1800` | Duración de la sesión del panel, de 60 a 86400 segundos. |
| `CertificateThumbprint` | Vacío al generar | Huella de un certificado con clave privada en `LocalMachine\My`. |
| `SessionSecret` | Se genera al instalar | Secreto de las sesiones; no debe conservarse el marcador de plantilla. |
| `OperatorUser` / `-OperatorUser` | `operador-panel` | Usuario del panel, distinto de las cuentas Windows que gestiona. |
| `DirectoryRdpGroup` / `-DirectoryRdpGroup` | Vacío (`S-1-5-32-555`) | Grupo de Active Directory que concede RDP; admite un SID, nombre o DN. Se puede indicar un grupo personalizado. |
| `PasswordSalt`, `PasswordHash`, `PasswordIterations` | Se generan al instalar | Contraseña derivada con PBKDF2-SHA256; por defecto 100000 iteraciones. |
| `DataDirectory` | `./data` | Ruta absoluta o relativa a `web-panel/`; guarda baneos, auditoría e historial. |

El instalador usa `-ListenAddress`, `-Port`, `-SessionTimeoutSeconds` y `-OperatorUser` al crear una configuración nueva. Si ya existe, conserva esos valores; modifica el JSON directamente si necesitas cambiar IP, puerto, timeout o directorio de datos y reinicia el panel. `-OperatorUser` también puede cambiar el usuario existente junto con `-ResetOperatorPassword`. `-LicenseSeatLimit` y `-DirectoryRdpGroup` actualizan una instalación existente si se indican explícitamente.

| Parámetro adicional del instalador | Uso |
| --- | --- |
| `-ConfigPath` | Ruta alternativa al JSON de configuración. |
| `-Password` | Contraseña del operador como `SecureString`; si se omite se solicita y confirma cuando hace falta. |
| `-ResetOperatorPassword` | Cambia la contraseña sin perder configuración, cupos ni datos. |
| `-TrustCertificate` | Importa el certificado público al almacén raíz del servidor local. |
| `-StartNow` | Registra la tarea y la inicia inmediatamente si no está ya en ejecución. |
| `-NoStartup` | Deshabilita la tarea si existe y no la inicia; no se puede combinar con `-StartNow`. |

Los cupos se consumen por usuarios activos con acceso RDP; una cuenta baneada o revocada no consume cupo. Para actualizar una instalación antigua con 25 cupos y reiniciar la tarea:

```powershell
.\web-panel\Install-Panel.ps1 -LicenseSeatLimit 50
Stop-ScheduledTask -TaskName RDP-WebPanel
Start-ScheduledTask -TaskName RDP-WebPanel
```

Para usar un grupo de dominio personalizado, configúralo y reinicia el panel:

```powershell
.\web-panel\Install-Panel.ps1 -DirectoryRdpGroup "RDP-Usuarios"
Stop-ScheduledTask -TaskName RDP-WebPanel
Start-ScheduledTask -TaskName RDP-WebPanel
```

La pertenencia al grupo se comprueba de forma recursiva. Si el acceso viene de otro grupo anidado, el panel lo reconoce como activo; al dar de baja, no elimina el grupo anidado completo y pide que quites esa pertenencia en el grupo correspondiente. El estado **Revocado** significa que no se detectó acceso RDP mediante los grupos comprobados; no significa que la cuenta falte en Active Directory. El panel no puede descubrir permisos concedidos únicamente por otras GPO. En un servidor miembro, el panel también consulta y gestiona la pertenencia local de `Remote Desktop Users` del servidor. El módulo `ActiveDirectory` debe estar instalado y la identidad que ejecuta el panel necesita permiso de lectura y de modificación de las cuentas y grupos que gestiona; en un controlador de dominio, `SYSTEM` tiene el contexto local del servidor.

## Inicio automático y administración de la tarea

El instalador registra `RDP-WebPanel` al arrancar Windows, con `SYSTEM`, privilegios elevados y sin navegador ni inicio de sesión interactivo. Se inicia con un retraso de 30 segundos; si el programador no pudo iniciarla al arrancar, lo intenta cuando esté disponible. No admite instancias simultáneas; ante fallos puede reintentar hasta tres veces, con un minuto de separación. La tarea no tiene límite de tiempo de ejecución.

```powershell
# Activar el inicio automático e iniciar ahora (si la tarea ya existe, la actualiza)
.\web-panel\Install-Panel.ps1 -StartNow

# Consultar y administrar la tarea
Get-ScheduledTask -TaskName RDP-WebPanel
Get-ScheduledTaskInfo -TaskName RDP-WebPanel
Start-ScheduledTask -TaskName RDP-WebPanel
Stop-ScheduledTask -TaskName RDP-WebPanel

# Deshabilitar el arranque futuro; si está corriendo, detenerla por separado
.\web-panel\Install-Panel.ps1 -NoStartup
Stop-ScheduledTask -TaskName RDP-WebPanel

# Habilitar de nuevo sin iniciar ahora
.\web-panel\Install-Panel.ps1
```

`Ready` significa que la tarea está habilitada, no que el panel esté escuchando. `Running` indica que el proceso sigue activo; `Get-ScheduledTaskInfo` muestra el último resultado. `-NoStartup` deshabilita la tarea, no la elimina; vuelve a ejecutar el instalador sin esa opción para habilitarla de nuevo. Si moviste el repositorio, vuelve a instalar desde su nueva ubicación para actualizar las rutas de la tarea.

Para comprobar el servicio desde el servidor:

```powershell
Test-NetConnection -ComputerName 10.10.0.5 -Port 8443
Invoke-WebRequest -UseBasicParsing -Uri "https://10.10.0.5:8443/"
```

En PowerShell 7, si no confías en el certificado del cliente, `Invoke-WebRequest -SkipCertificateCheck` permite una comprobación puntual; no deshabilites la validación del navegador ni uses esa opción como sustituto de una instalación de confianza.

## Funciones del panel

### Usuarios

- **Nuevo usuario:** en un dominio crea una cuenta de Active Directory en el contenedor `Users` y la añade al grupo RDP configurado; en un grupo de trabajo crea una cuenta local y añade solo el grupo RDP (`S-1-5-32-555`). Nombre de 1 a 20 caracteres (letras, números, punto, guion o guion bajo), contraseña de al menos 8 caracteres que cumpla la política de Windows y nombre completo opcional (hasta 64 caracteres). Para la descripción opcional, usa como máximo 48 caracteres para respetar el límite de `New-LocalUser`.
- **Reasignar RDP:** devuelve el acceso a una cuenta revocada si hay cupo y la cuenta no está baneada.
- **Dar de baja:** revoca el acceso RDP y cierra sus sesiones, pero conserva la cuenta local o de Active Directory y libera su cupo; no elimina la cuenta.
- **Banear:** cierra sesiones y deshabilita la cuenta; permite motivo (hasta 200 caracteres) y duración opcional en minutos. Sin duración, el baneo es indefinido.
- **Desbanear:** habilita la cuenta de nuevo. Los baneos temporales vencidos se procesan cada minuto y al consultar usuarios.
- **Protección:** las cuentas administradoras, las de `AdminCount=1` en AD y las integradas con RID `-500`, `-501`, `-502` (`krbtgt`), `-503` y `-504` no se muestran ni pueden modificarse desde estas acciones. Las operaciones que cambian datos también comprueban un token CSRF.
- El **último acceso de la cuenta** es el de la cuenta local o de Active Directory, no necesariamente una conexión RDP. En AD se consulta `LastLogonDate`, que puede no reflejar accesos recientes si no se ha replicado. Para entradas y salidas RDP usa **Historial RDP**.

### Sesiones

Muestra sesiones abiertas o desconectadas de cuentas no administradoras, su ID, nombre de sesión, estado, hora de conexión e inactividad. Puedes cerrar una sesión de un usuario no administrador; esto puede provocar pérdida de trabajo no guardado. La vista usa `quser.exe` y `logoff.exe`, no conserva un historial de sesiones cerradas. La hora se muestra como la proporciona `quser`.

### Monitoreo

Muestra CPU y núcleos físicos/lógicos, RAM, espacio de discos locales, los 10 procesos con mayor consumo de memoria, nombre del servidor y tiempo encendido. Consulta el estado de `TermService` y `cloudflared`, además de contar sesiones activas y desconectadas de usuarios no administradores. `NotInstalled` significa que no se detectó el servicio en ese servidor; si `cloudflared` corre en otro host, verifica su estado allí.

### Historial RDP

Permite buscar por usuario, filtrar por tipo de evento y paginar. En **Usuarios** y **Sesiones**, el botón **Ver historial** abre todos los eventos de esa cuenta. Por defecto se busca el nombre exacto sin distinguir mayúsculas: `ana` encuentra `ana` y `DOMINIO\ana`, pero no `juana`; escribe `DOMINIO\ana` para limitarlo a ese dominio. Marca **Buscar coincidencias parciales** si necesitas buscar por fragmentos. Muestra usuario, evento, fecha/hora del navegador, ID de sesión e IP de origen si está disponible. Incluye eventos de administradores y de cuentas ya eliminadas si Windows conserva sus eventos o el panel ya los importó. Los tipos son:

| Evento Windows | Evento del panel | Significado |
| --- | --- | --- |
| `21` | Entrada | Inicio de sesión RDP. |
| `23` | Salida (cierre) | Cierre de sesión RDP. |
| `24` | Desconexión | La sesión queda desconectada; no equivale a cerrar sesión. |
| `25` | Reconexión | Reconexión a una sesión existente. |

El historial usa el registro operativo `Microsoft-Windows-TerminalServices-LocalSessionManager/Operational`. Excluye sesiones de consola y cuentas del sistema; una sesión marcada `LOCAL` no se registra como acceso remoto. La IP proviene del evento de Windows y, si RDP atraviesa un túnel local, puede ser la IP del túnel y no la del cliente final. Si Windows no la proporciona en un evento posterior, el panel puede reutilizar la IP conocida de la misma sesión; si no la conoce, la interfaz muestra `No disponible`.

## Historial RDP y archivos de datos

| Archivo en `DataDirectory` | Uso |
| --- | --- |
| `rdp-history.json` | Historial RDP importado, cursor de sincronización y datos de sesiones; se escribe atómicamente. |
| `audit.jsonl` | Auditoría de las acciones del panel (login/logout, altas, revocaciones, baneos, cierres y operaciones bloqueadas), separada del historial RDP. |
| `bans.json` | Baneos, motivo, operador y vencimiento; se usa para desbanear automáticamente. |

El panel sincroniza el historial al arrancar, cada minuto y al consultar la pestaña **Historial RDP**. La primera sincronización importa los eventos que Windows aún conserve; no puede reconstruir eventos eliminados previamente ni los que no se generaron mientras el registro estaba deshabilitado. Los eventos ya importados permanecen aunque después se eliminen de Windows. Conserva y respalda `DataDirectory` si necesitas retención prolongada; no hay una base de datos externa ni una política de purga configurada por el panel.

Para comprobar o habilitar el registro operativo:

```powershell
Get-WinEvent -ListLog "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
wevtutil sl "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational" /e:true
```

## API del panel

La interfaz usa una API JSON en el mismo origen HTTPS. La cookie de sesión es `HttpOnly`, `Secure` y `SameSite=Strict`; la sesión se extiende al usar el panel y el timeout por defecto es de 30 minutos. El login limita los intentos fallidos a cinco por IP en cinco minutos. Para solicitudes autenticadas que modifican datos, envía también la cabecera `X-CSRF-Token` recibida al iniciar sesión.

| Método | Ruta | Uso |
| --- | --- | --- |
| `GET` | `/api/auth/me` | Estado de autenticación y, si hay sesión, usuario y token CSRF. |
| `POST` | `/api/auth/login` | Iniciar sesión con `username` y `password`. |
| `POST` | `/api/auth/logout` | Cerrar la sesión del panel; requiere CSRF. |
| `GET` | `/api/users` | Lista de cuentas gestionadas y resumen de cupos. |
| `POST` | `/api/users/create` | Crear cuenta con `userName`, `password` y opcionalmente `fullName`, `description`. |
| `POST` | `/api/users/reassign` | Reasignar RDP con `userName`. |
| `POST` | `/api/users/revoke` | Revocar RDP con `userName`. |
| `POST` | `/api/users/ban` | Banear con `userName` y opcionalmente `reason`, `durationMinutes`. |
| `POST` | `/api/users/unban` | Desbanear con `userName`. |
| `GET` | `/api/sessions` | Sesiones abiertas/desconectadas de cuentas no administradoras. |
| `POST` | `/api/sessions/logoff` | Cerrar la sesión indicada por `sessionId`. |
| `GET` | `/api/resources` | Recursos del servidor y estado de los servicios. |
| `GET` | `/api/history` | Historial RDP; filtros opcionales `user`, `exact`, `action`, `offset` y `limit`. |

Los valores de `action` para el historial son `login`, `logout`, `disconnect` y `reconnect`. `exact=true` busca el nombre exacto (sin distinguir mayúsculas) y, con un nombre cualificado, exige el dominio indicado; por compatibilidad, omitir `exact` o indicar `false` mantiene la búsqueda parcial. `offset` es un índice desde cero; `limit` va de 1 a 100 y por defecto es 50. Los resultados se ordenan del evento más reciente al más antiguo e incluyen `entries`, `total`, `offset`, `limit` y `syncedAt`.

## Solución de problemas

| Síntoma | Comprobaciones |
| --- | --- |
| La IP Loopback no aparece | Ejecuta el script 01 como administrador y comprueba `Get-NetIPAddress -InterfaceAlias "CF-ZeroTrust-Loopback" -AddressFamily IPv4`. Si hay conflicto de IP, el script informa de la otra interfaz. |
| RDP no responde desde un cliente | Comprueba la ruta privada y Split Tunnels de Cloudflare, `Get-Service TermService`, `Test-NetConnection -ComputerName 10.10.0.5 -Port 3389` y las reglas del firewall. Si `cloudflared` está en otro host, prueba desde ese host y revisa `-AllowedConnectorIPs`. |
| RDP vuelve a la configuración anterior | Revisa las advertencias de GPO del script 02 y `gpresult /h resultado.html`; una GPO puede sobrescribir el registro al actualizarse. |
| El panel no inicia | Comprueba `Get-ScheduledTask -TaskName RDP-WebPanel`, `Get-ScheduledTaskInfo -TaskName RDP-WebPanel` y que Pode esté disponible para la identidad de la tarea. Si lo arrancaste manualmente, comprueba el error en consola y que la IP de escucha exista en el servidor. |
| El panel no responde desde otro equipo | Conecta WARP, comprueba la ruta privada, `Test-NetConnection -ComputerName 10.10.0.5 -Port 8443` y el firewall de Windows. El script de RDP no abre `8443`. |
| El navegador no confía en el certificado | En el servidor ejecuta el instalador con `-TrustCertificate`; en otro equipo importa el `.cer` público al almacén raíz de confianza. Comprueba que el certificado corresponda a la IP/host usado. |
| El historial muestra un error | Comprueba que el registro operativo esté habilitado y que `SYSTEM` pueda leerlo. Consulta también el visor de eventos y vuelve a cargar la pestaña. |
| El historial está vacío o falta una conexión | Windows solo conserva los eventos disponibles en su registro; el panel no puede recuperar eventos ya eliminados. La primera sincronización depende de esa retención y las sesiones de consola no se muestran. |
| No se puede crear un usuario | Comprueba cupos libres y que el nombre no esté usado, sea de 1 a 20 caracteres y la contraseña cumpla la política de Windows. Para una descripción local, no superes 48 caracteres. |
| Las cuentas de AD aparecen como revocadas | Comprueba su pertenencia al grupo `Remote Desktop Users` (`S-1-5-32-555`) o configura `-DirectoryRdpGroup` si usas otro grupo. El panel no puede inferir acceso concedido únicamente por GPO. Si el módulo AD no está disponible, instala `RSAT-AD-PowerShell`. |

## Pruebas

Desde la raíz del repositorio, con Pester 3 instalado (las pruebas PowerShell usan esa sintaxis):

```powershell
Invoke-Pester -Path .\scripts\tests
Invoke-Pester -Path .\web-panel\tests
```

Las pruebas de la interfaz y la API del navegador usan Node.js (sin paquetes externos):

```powershell
node --test .\web-panel\tests\panel.test.cjs
```

## Estructura del repositorio

```text
win2025-rdp-cloudflare-zt/
├── scripts/
│   ├── 01-Configurar-Loopback-Cloudflare.ps1
│   ├── 02-Configurar-RDP-Cloudflare.ps1
│   ├── 03-Crear-Usuario-RDP.ps1
│   └── tests/ (RdpScripts.Tests.ps1, ActiveDirectoryRdp.Tests.ps1)
├── web-panel/
│   ├── Install-Panel.ps1
│   ├── Start-Panel.ps1
│   ├── config.example.json
│   ├── lib/ (RdpHelpers.ps1, RdpHistory.ps1)
│   ├── public/ (index.html, styles.css, app.js)
│   └── tests/ (InstallPanel.Tests.ps1, SessionCookie.Tests.ps1,
│               UserSnapshot.Tests.ps1, RdpHistory.Tests.ps1, panel.test.cjs)
├── .gitignore
├── LICENSE
└── README.md
```

`web-panel/config.json`, `web-panel/data/` y `web-panel/certs/` se generan localmente y están excluidos de Git.

## Buenas prácticas de seguridad

Este repositorio es **público**. **No subas** nunca:

- Tokens de túnel de Cloudflare ni API tokens.
- Contraseñas en texto plano, claves privadas, certificados `.pfx` ni credenciales.
- IPs públicas reales, datos sensibles de usuarios/administradores ni archivos de auditoría.
- Archivos de configuración o datos locales (`.env`, `.local.psd1`, `config.yml`, `config.json`, `data/`).

Mantén el panel en la red privada y limita quién puede acceder al operador. No copies la clave privada del certificado; comparte únicamente el `.cer` público cuando corresponda.

## Licencia

Distribuido bajo la licencia [MIT](LICENSE).
