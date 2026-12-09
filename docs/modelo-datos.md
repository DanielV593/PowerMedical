# Modelo de datos implementado

Base local SQLite, inicializada por el backend al arrancar.

## Tabla `users`

| Campo | Tipo | Restricción |
|---|---|---|
| id | INTEGER | Primary key |
| nombres | TEXT | NOT NULL |
| apellidos | TEXT | NOT NULL |
| telefono | TEXT | Opcional |
| email | TEXT | NOT NULL, UNIQUE, case-insensitive |
| password_hash | TEXT | NOT NULL |
| is_active | INTEGER | NOT NULL, default 0 |
| created_at | TEXT | NOT NULL |
| updated_at | TEXT | NOT NULL |

## Tabla `activation_tokens`

| Campo | Tipo | Restricción |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | NOT NULL, foreign key a users(id), ON DELETE CASCADE |
| token_hash | TEXT | NOT NULL, UNIQUE |
| expires_at | TEXT | NOT NULL |
| used_at | TEXT | Nullable |
| created_at | TEXT | NOT NULL |

Relación: un usuario puede tener varios tokens de activación; cada token pertenece a un único usuario.

## Tabla `roles`

| Campo | Tipo | Restricción |
|---|---|---|
| id | INTEGER | Primary key |
| name | TEXT | NOT NULL, UNIQUE |

Roles precargados: `ADMINISTRADOR`, `BODEGA` y `VENTAS`.

## Tabla `user_roles`

| Campo | Tipo | Restricción |
|---|---|---|
| user_id | INTEGER | FK a users(id), parte de la PK compuesta |
| role_id | INTEGER | FK a roles(id), parte de la PK compuesta |
| assigned_by | INTEGER | FK opcional a users(id) |
| assigned_at | TEXT | NOT NULL |

Relación N:M entre usuarios y roles. El registro público no asigna roles; un administrador existente los asigna desde el Dashboard. Las nuevas cuentas quedan sin roles hasta esa asignación.

## Tabla `user_sessions`

| Campo | Tipo | Restricción |
|---|---|---|
| id | INTEGER | Primary key |
| user_id | INTEGER | NOT NULL, FK a users(id) |
| token_hash | TEXT | NOT NULL, UNIQUE; SHA-256 del identificador JWT |
| expires_at | TEXT | NOT NULL |
| revoked_at | TEXT | Nullable; se establece al cerrar sesión |
| created_at | TEXT | NOT NULL |

Cada JWT tiene un identificador de sesión. El backend verifica su hash en esta tabla en cada endpoint protegido e invalida la sesión al hacer logout.

## Esquema no implementado

Las entidades operativas de productos, proveedores, lotes, compras, ventas, movimientos y alertas son parte del alcance futuro de PowerMedical; no existen en la base de datos actual.
