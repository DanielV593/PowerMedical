# PowerMedical

Módulo web de registro, activación por correo y autenticación para PowerMedical, distribuidora mayorista de medicamentos e insumos médicos en Quito.

## Alcance implementado

- Registro de usuarios y activación mediante correo.
- Login y logout con JWT en cookie HttpOnly.
- Sesiones almacenadas y revocadas en SQLite.
- Roles `ADMINISTRADOR`, `BODEGA` y `VENTAS`; los nuevos usuarios no reciben rol hasta que un administrador lo asigne.
- Dashboard autenticado y gestión administrativa de roles.
- Los módulos de inventario, compras, ventas y proveedores aún no están implementados; el Dashboard los identifica como pendientes.

## Tecnologías

- Node.js 20 o superior y Express.
- HTML, CSS y JavaScript servido por Express.
- SQLite mediante better-sqlite3.
- bcryptjs, Zod, jsonwebtoken, Nodemailer, Helmet y express-rate-limit.

## Instalación y ejecución

Desde PowerShell:

```powershell
cd C:\Users\ADM-DGIP\Desktop\PowerMedical\backend
Copy-Item .env.example .env
npm install
npm start
```

Abre `http://localhost:3001`. El frontend se sirve desde el backend; no necesita servidor separado.

Configura `backend/.env`:

| Variable | Uso |
|---|---|
| `PORT` | Puerto HTTP |
| `JWT_SECRET` | Secreto privado; reemplazar el valor de ejemplo |
| `APP_URL` | URL base usada para enlaces de activación |
| `DB_PATH` | Ruta local de la base SQLite |
| `ACTIVATION_TOKEN_TTL_MINUTES` | Duración del token de activación |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `SMTP_FROM` | Envío de correo SMTP |

Si no configuras SMTP, Nodemailer crea una cuenta temporal de Ethereal. El Dashboard de notificación muestra el enlace de vista previa del mensaje; Ethereal sirve para pruebas y no entrega a un buzón real.

## Crear el primer administrador

El bootstrap crea un administrador activo y falla si ya existe uno. Desde PowerShell, en `backend/`, configura los datos solo para el proceso local:

```powershell
$env:PM_ADMIN_NOMBRES = Read-Host "Nombres"
$env:PM_ADMIN_APELLIDOS = Read-Host "Apellidos"
$env:PM_ADMIN_EMAIL = Read-Host "Correo"
$securePassword = Read-Host "Contraseña (12+ caracteres, mayúscula, minúscula, número y símbolo)" -AsSecureString
$env:PM_ADMIN_PASSWORD = [System.Net.NetworkCredential]::new("", $securePassword).Password
npm run create-admin
Remove-Item Env:\PM_ADMIN_NOMBRES, Env:\PM_ADMIN_APELLIDOS, Env:\PM_ADMIN_EMAIL, Env:\PM_ADMIN_PASSWORD
```

No agregues estas variables a `.env` ni las publiques. El primer administrador puede asignar roles desde la sección **Usuarios y roles** del Dashboard.

## Vistas

- `/register.html`: registro.
- `/notificacion.html`: confirmación y correo de prueba.
- `/activate.html?token=...`: activación.
- `/login.html`: autenticación.
- `/dashboard.html`: panel autenticado y administración de roles según permisos.

## API

| Método | Ruta | Acceso |
|---|---|---|
| `POST` | `/api/register` | Público |
| `GET` | `/api/activate/:token` | Público |
| `POST` | `/api/login` | Público |
| `POST` | `/api/logout` | Sesión activa |
| `GET` | `/api/me` | Sesión activa |
| `GET` | `/api/dashboard` | Sesión activa |
| `GET` | `/api/admin/users` | Rol `ADMINISTRADOR` |
| `PUT` | `/api/admin/users/:id/roles` | Rol `ADMINISTRADOR` |

## Pruebas

Desde `backend/`:

```powershell
npm test
```

Incluye los 14 casos solicitados y pruebas adicionales de autorización por rol, protección del último administrador y revocación del JWT al cerrar sesión, además de verificación del hash de contraseña. La prueba de correo usa un transportador simulado; para comprobar entrega real configura SMTP y prueba el registro manualmente.

## Seguridad

- Contraseñas con bcryptjs (costo 12); no se devuelven hashes.
- Tokens de activación aleatorios de 32 bytes, almacenados como SHA-256, de un solo uso y con expiración configurable.
- JWT con vigencia de 8 horas; el identificador de sesión se almacena como hash y se revoca en logout.
- Cookies HttpOnly y SameSite=Lax; Secure se activa en producción.
- Zod valida solicitudes en backend; SQLite impone unicidad de correo sin distinguir mayúsculas.
- Roles no seleccionables durante el registro; solo administradores pueden asignarlos.
- Helmet y límite de solicitudes en rutas `/api`.
- Mantén `.env` fuera de Git y cambia el secreto JWT de ejemplo antes de usar el sistema.

## Documentación y evidencias locales

- [Modelo de datos](docs/modelo-datos.md) y [descripción del proyecto](docs/descripcion-proyecto.md).
- Documento Word y PDF del proyecto integrador en la raíz.
- `docs/evidencias/` contiene capturas de las cinco vistas, la vista previa Ethereal, evidencia redactada del hash y el reporte de pruebas.
- No se ha configurado un repositorio remoto de GitHub; la URL debe añadirse cuando el grupo proporcione el repositorio.
