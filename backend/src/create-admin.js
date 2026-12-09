require("dotenv").config();

const bcrypt = require("bcryptjs");
const { createDatabase } = require("./database");

const required = [
  "PM_ADMIN_NOMBRES",
  "PM_ADMIN_APELLIDOS",
  "PM_ADMIN_EMAIL",
  "PM_ADMIN_PASSWORD"
];
const missing = required.filter((name) => !process.env[name]);

if (missing.length) {
  console.error(`Faltan variables para crear el administrador: ${missing.join(", ")}`);
  process.exit(1);
}

const nombres = process.env.PM_ADMIN_NOMBRES.trim();
const apellidos = process.env.PM_ADMIN_APELLIDOS.trim();
const email = process.env.PM_ADMIN_EMAIL.trim().toLowerCase();
const password = process.env.PM_ADMIN_PASSWORD;

if (nombres.length < 2 || apellidos.length < 2 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
  console.error("Nombres, apellidos o correo inválidos.");
  process.exit(1);
}

if (
  password.length < 12 ||
  !/[A-Z]/.test(password) ||
  !/[a-z]/.test(password) ||
  !/[0-9]/.test(password) ||
  !/[^A-Za-z0-9]/.test(password)
) {
  console.error("La contraseña debe tener 12 caracteres, mayúscula, minúscula, número y símbolo.");
  process.exit(1);
}

const db = createDatabase();
try {
  const activeAdmin = db.prepare(`
    SELECT 1
    FROM user_roles ur
    JOIN roles r ON r.id = ur.role_id
    JOIN users u ON u.id = ur.user_id
    WHERE r.name = 'ADMINISTRADOR' AND u.is_active = 1
    LIMIT 1
  `).get();
  if (activeAdmin) {
    throw new Error("Ya existe un administrador activo. No se creó otra cuenta.");
  }
  if (db.prepare("SELECT 1 FROM users WHERE email = ?").get(email)) {
    throw new Error("El correo ya está registrado. No se modificó esa cuenta.");
  }

  const passwordHash = bcrypt.hashSync(password, 12);
  const createAdmin = db.transaction(() => {
    const user = db.prepare(`
      INSERT INTO users (nombres, apellidos, email, password_hash, is_active)
      VALUES (?, ?, ?, ?, 1)
    `).run(nombres, apellidos, email, passwordHash);
    db.prepare(`
      INSERT INTO user_roles (user_id, role_id)
      SELECT ?, id FROM roles WHERE name = 'ADMINISTRADOR'
    `).run(user.lastInsertRowid);
  });
  createAdmin();
  console.log(`Administrador creado: ${email}`);
} catch (error) {
  console.error(error.message);
  process.exitCode = 1;
} finally {
  db.close();
}
