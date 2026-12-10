const path = require("path");
const crypto = require("crypto");
const express = require("express");
const cookieParser = require("cookie-parser");
const helmet = require("helmet");
const cors = require("cors");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");
const rateLimit = require("express-rate-limit");
const { z } = require("zod");
const { createDatabase } = require("./database");
const { createMailer, sendActivationEmail } = require("./mailer");

const registerSchema = z.object({
  nombres: z.string().trim().min(2, "Los nombres son obligatorios"),
  apellidos: z.string().trim().min(2, "Los apellidos son obligatorios"),
  telefono: z.string().trim().regex(/^(\+?[0-9][0-9 -]{6,14})$/, "Teléfono inválido").or(z.literal("")),
  email: z.string().trim().email("Correo electrónico inválido").max(254),
  password: z.string()
    .min(12, "La contraseña debe tener al menos 12 caracteres")
    .regex(/[A-Z]/, "Incluye al menos una mayúscula")
    .regex(/[a-z]/, "Incluye al menos una minúscula")
    .regex(/[0-9]/, "Incluye al menos un número")
    .regex(/[^A-Za-z0-9]/, "Incluye al menos un símbolo"),
  confirmPassword: z.string()
}).refine((data) => data.password === data.confirmPassword, {
  message: "Las contraseñas no coinciden",
  path: ["confirmPassword"]
});

const loginSchema = z.object({
  email: z.string().trim().email("Correo electrónico inválido"),
  password: z.string().min(1, "La contraseña es obligatoria")
});

const roleAssignmentSchema = z.object({
  roles: z.array(z.enum(["ADMINISTRADOR", "BODEGA", "VENTAS"]))
    .max(3)
    .refine((roles) => new Set(roles).size === roles.length, "Los roles no pueden repetirse")
});

const adminUserCreateSchema = z.object({
  nombres: z.string().trim().min(2, "Los nombres son obligatorios"),
  apellidos: z.string().trim().min(2, "Los apellidos son obligatorios"),
  telefono: z.string().trim().regex(/^(\+?[0-9][0-9 -]{6,14})$/, "Teléfono inválido").or(z.literal("")),
  email: z.string().trim().email("Correo electrónico inválido").max(254),
  password: z.string()
    .min(12, "La contraseña debe tener al menos 12 caracteres")
    .regex(/[A-Z]/, "Incluye al menos una mayúscula")
    .regex(/[a-z]/, "Incluye al menos una minúscula")
    .regex(/[0-9]/, "Incluye al menos un número")
    .regex(/[^A-Za-z0-9]/, "Incluye al menos un símbolo"),
  is_active: z.boolean().optional().default(true),
  roles: z.array(z.enum(["ADMINISTRADOR", "BODEGA", "VENTAS"]))
    .max(3)
    .refine((roles) => new Set(roles).size === roles.length, "Los roles no pueden repetirse")
    .optional()
    .default([])
});

const adminUserUpdateSchema = z.object({
  nombres: z.string().trim().min(2, "Los nombres son obligatorios"),
  apellidos: z.string().trim().min(2, "Los apellidos son obligatorios"),
  telefono: z.string().trim().regex(/^(\+?[0-9][0-9 -]{6,14})$/, "Teléfono inválido").or(z.literal("")),
  email: z.string().trim().email("Correo electrónico inválido").max(254),
  password: z.string()
    .min(12, "La contraseña debe tener al menos 12 caracteres")
    .regex(/[A-Z]/, "Incluye al menos una mayúscula")
    .regex(/[a-z]/, "Incluye al menos una minúscula")
    .regex(/[0-9]/, "Incluye al menos un número")
    .regex(/[^A-Za-z0-9]/, "Incluye al menos un símbolo")
    .optional()
    .or(z.literal("")),
  is_active: z.boolean(),
  roles: z.array(z.enum(["ADMINISTRADOR", "BODEGA", "VENTAS"]))
    .max(3)
    .refine((roles) => new Set(roles).size === roles.length, "Los roles no pueden repetirse")
});

function createApp(options = {}) {
  const app = express();
  const db = options.db || createDatabase(options.dbPath);
  let mailerPromise = options.mailerPromise || createMailer();

  app.use(helmet({ contentSecurityPolicy: false }));
  app.use(cors({ origin: false, credentials: true }));
  app.use(express.json({ limit: "16kb" }));
  app.use(cookieParser());

  app.use("/api", rateLimit({
    windowMs: 15 * 60 * 1000,
    limit: 100,
    standardHeaders: "draft-8",
    legacyHeaders: false
  }));

  function getUserRoles(userId) {
    return db.prepare(`
      SELECT r.name
      FROM roles r
      JOIN user_roles ur ON ur.role_id = r.id
      WHERE ur.user_id = ?
      ORDER BY r.name
    `).all(userId).map((role) => role.name);
  }

  function createSession(user) {
    const sessionId = crypto.randomBytes(32).toString("hex");
    const sessionHash = crypto.createHash("sha256").update(sessionId).digest("hex");
    const expiresAt = db.prepare("SELECT datetime('now', '+8 hours') AS expires_at").get().expires_at;

    db.prepare(`
      INSERT INTO user_sessions (user_id, token_hash, expires_at)
      VALUES (?, ?, ?)
    `).run(user.id, sessionHash, expiresAt);

    return jwt.sign(
      { sub: String(user.id), email: user.email },
      process.env.JWT_SECRET,
      { expiresIn: "8h", issuer: "powermedical", jwtid: sessionId }
    );
  }

  function authRequired(req, res, next) {
    const token = req.cookies?.pm_session;
    if (!token) return res.status(401).json({ error: "No autorizado" });

    let payload;
    try {
      payload = jwt.verify(token, process.env.JWT_SECRET, { issuer: "powermedical" });
    } catch (error) {
      if (error instanceof jwt.JsonWebTokenError || error instanceof jwt.TokenExpiredError) {
        return res.status(401).json({ error: "No autorizado" });
      }
      return next(error);
    }

    if (!payload.jti) return res.status(401).json({ error: "No autorizado" });
    const sessionHash = crypto.createHash("sha256").update(payload.jti).digest("hex");
    const session = db.prepare(`
      SELECT id
      FROM user_sessions
      WHERE user_id = ?
        AND token_hash = ?
        AND revoked_at IS NULL
        AND expires_at > datetime('now')
    `).get(payload.sub, sessionHash);
    if (!session) return res.status(401).json({ error: "No autorizado" });

    const user = db.prepare(`
      SELECT id, nombres, apellidos, telefono, email, is_active
      FROM users
      WHERE id = ?
    `).get(payload.sub);
    if (!user || !user.is_active) return res.status(401).json({ error: "No autorizado" });

    req.user = { ...user, roles: getUserRoles(user.id) };
    req.sessionId = session.id;
    next();
  }

  function requireRole(role) {
    return (req, res, next) => {
      if (!req.user?.roles.includes(role)) {
        return res.status(403).json({ error: "No tiene permisos para esta operación" });
      }
      next();
    };
  }

  app.post("/api/register", async (req, res) => {
    const parsed = registerSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({
        error: "Datos inválidos",
        fields: parsed.error.flatten().fieldErrors
      });
    }

    const data = parsed.data;
    const email = data.email.toLowerCase();
    if (db.prepare("SELECT id FROM users WHERE email = ?").get(email)) {
      return res.status(409).json({ error: "El correo electrónico ya está registrado" });
    }

    try {
      const passwordHash = await bcrypt.hash(data.password, 12);
      const insertUser = db.prepare(`
        INSERT INTO users (nombres, apellidos, telefono, email, password_hash)
        VALUES (?, ?, ?, ?, ?)
      `);
      const result = insertUser.run(data.nombres, data.apellidos, data.telefono || null, email, passwordHash);
      const user = db.prepare("SELECT id, nombres, email FROM users WHERE id = ?").get(result.lastInsertRowid);

      const rawToken = crypto.randomBytes(32).toString("hex");
      const tokenHash = crypto.createHash("sha256").update(rawToken).digest("hex");
      const ttl = Number(process.env.ACTIVATION_TOKEN_TTL_MINUTES || 60);
      db.prepare(`
        INSERT INTO activation_tokens (user_id, token_hash, expires_at)
        VALUES (?, ?, datetime('now', ?))
      `).run(user.id, tokenHash, `+${ttl} minutes`);

      const activationUrl = `${process.env.APP_URL || "http://localhost:3001"}/activate.html?token=${encodeURIComponent(rawToken)}`;
      const mailer = await mailerPromise;
      const previewUrl = await sendActivationEmail(mailer.transporter, user, activationUrl);

      res.status(201).json({
        message: "Cuenta creada. Revisa tu correo para activarla.",
        previewUrl: mailer.delivery === "ethereal" ? previewUrl : undefined
      });
    } catch (error) {
      console.error("Error al registrar:", error);
      res.status(500).json({ error: "No se pudo crear la cuenta" });
    }
  });

  app.get("/api/activate/:token", (req, res) => {
    const tokenHash = crypto.createHash("sha256").update(req.params.token).digest("hex");
    const record = db.prepare(`
      SELECT t.id, t.user_id, t.used_at, t.expires_at, u.is_active
      FROM activation_tokens t
      JOIN users u ON u.id = t.user_id
      WHERE t.token_hash = ?
    `).get(tokenHash);

    if (!record) return res.status(400).json({ error: "Token inválido" });
    if (record.used_at) return res.status(400).json({ error: "El token ya fue utilizado" });
    if (record.is_active) return res.status(400).json({ error: "La cuenta ya fue activada" });
    if (new Date(record.expires_at + "Z").getTime() <= Date.now()) {
      return res.status(400).json({ error: "El token ha expirado" });
    }

    const activate = db.transaction(() => {
      db.prepare("UPDATE users SET is_active = 1, updated_at = datetime('now') WHERE id = ?").run(record.user_id);
      db.prepare("UPDATE activation_tokens SET used_at = datetime('now') WHERE id = ?").run(record.id);
    });
    activate();
    res.json({ message: "Cuenta activada correctamente" });
  });

  app.post("/api/login", async (req, res) => {
    const parsed = loginSchema.safeParse(req.body);
    if (!parsed.success) return res.status(400).json({ error: "Datos inválidos" });
    const user = db.prepare("SELECT * FROM users WHERE email = ?").get(parsed.data.email.toLowerCase());
    if (!user) return res.status(401).json({ error: "Correo o contraseña incorrectos" });
    if (!await bcrypt.compare(parsed.data.password, user.password_hash)) {
      return res.status(401).json({ error: "Correo o contraseña incorrectos" });
    }
    if (!user.is_active) return res.status(403).json({ error: "La cuenta aún no está activada" });

    res.cookie("pm_session", createSession(user), {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      maxAge: 8 * 60 * 60 * 1000,
      path: "/"
    });
    res.json({
      message: "Inicio de sesión exitoso",
      user: { id: user.id, nombres: user.nombres, apellidos: user.apellidos, email: user.email }
    });
  });

  app.post("/api/logout", authRequired, (req, res) => {
    db.prepare("UPDATE user_sessions SET revoked_at = datetime('now') WHERE id = ?").run(req.sessionId);
    res.clearCookie("pm_session", {
      httpOnly: true,
      secure: process.env.NODE_ENV === "production",
      sameSite: "lax",
      path: "/"
    });
    res.json({ message: "Sesión finalizada" });
  });

  app.get("/api/me", authRequired, (req, res) => {
    res.json({ user: req.user });
  });

  app.get("/api/dashboard", authRequired, (req, res) => {
    const roles = req.user.roles;
    const isAdmin = roles.includes("ADMINISTRADOR");
    const isWarehouse = roles.includes("BODEGA");
    const isSales = roles.includes("VENTAS");

    res.json({
      user: req.user,
      modules: [
        {
          id: "users",
          title: "Administración de usuarios",
          available: isAdmin,
          implemented: true
        },
        {
          id: "inventory",
          title: "Inventario y lotes",
          available: isAdmin || isWarehouse || isSales,
          implemented: false
        },
        {
          id: "purchases",
          title: "Compras y proveedores",
          available: isAdmin || isWarehouse,
          implemented: false
        },
        {
          id: "sales",
          title: "Ventas",
          available: isAdmin || isSales,
          implemented: false
        }
      ]
    });
  });

  function parseUserId(raw) {
    const id = Number(raw);
    if (!Number.isSafeInteger(id) || id < 1) return null;
    return id;
  }

  function getUserRecord(userId) {
    const user = db.prepare(`
      SELECT u.id, u.nombres, u.apellidos, u.telefono, u.email, u.is_active, u.created_at,
        GROUP_CONCAT(r.name, ',') AS role_names
      FROM users u
      LEFT JOIN user_roles ur ON ur.user_id = u.id
      LEFT JOIN roles r ON r.id = ur.role_id
      WHERE u.id = ?
      GROUP BY u.id
    `).get(userId);
    if (!user) return null;
    const { role_names, ...rest } = user;
    return { ...rest, roles: role_names ? role_names.split(",").sort() : [] };
  }

  function listUsers() {
    return db.prepare(`
      SELECT u.id, u.nombres, u.apellidos, u.telefono, u.email, u.is_active, u.created_at,
        GROUP_CONCAT(r.name, ',') AS role_names
      FROM users u
      LEFT JOIN user_roles ur ON ur.user_id = u.id
      LEFT JOIN roles r ON r.id = ur.role_id
      GROUP BY u.id
      ORDER BY u.created_at DESC, u.id DESC
    `).all().map(({ role_names, ...user }) => ({
      ...user,
      roles: role_names ? role_names.split(",").sort() : []
    }));
  }

  function setUserRoles(userId, roles, assignedBy) {
    db.prepare("DELETE FROM user_roles WHERE user_id = ?").run(userId);
    const assignRole = db.prepare(`
      INSERT INTO user_roles (user_id, role_id, assigned_by)
      SELECT ?, id, ?
      FROM roles
      WHERE name = ?
    `);
    for (const role of roles) assignRole.run(userId, assignedBy, role);
  }

  function wouldRemoveLastActiveAdmin(userId, nextRoles, nextIsActive) {
    const currentAdmin = db.prepare(`
      SELECT 1 FROM user_roles ur JOIN roles r ON r.id = ur.role_id
      WHERE ur.user_id = ? AND r.name = 'ADMINISTRADOR'
    `).get(userId);
    if (!currentAdmin) return false;
    const remainsAdmin = nextRoles.includes("ADMINISTRADOR") && nextIsActive;
    if (remainsAdmin) return false;
    const activeAdmins = db.prepare(`
      SELECT COUNT(*) AS count
      FROM user_roles ur
      JOIN roles r ON r.id = ur.role_id
      JOIN users u ON u.id = ur.user_id
      WHERE r.name = 'ADMINISTRADOR' AND u.is_active = 1
    `).get().count;
    return activeAdmins <= 1;
  }

  app.get("/api/admin/users", authRequired, requireRole("ADMINISTRADOR"), (req, res) => {
    res.json({ users: listUsers() });
  });

  app.get("/api/admin/users/:id", authRequired, requireRole("ADMINISTRADOR"), (req, res) => {
    const userId = parseUserId(req.params.id);
    if (!userId) return res.status(400).json({ error: "Identificador de usuario inválido" });
    const user = getUserRecord(userId);
    if (!user) return res.status(404).json({ error: "Usuario no encontrado" });
    res.json({ user });
  });

  app.post("/api/admin/users", authRequired, requireRole("ADMINISTRADOR"), async (req, res) => {
    const parsed = adminUserCreateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Datos inválidos", fields: parsed.error.flatten().fieldErrors });
    }
    const data = parsed.data;
    const email = data.email.toLowerCase();
    if (db.prepare("SELECT id FROM users WHERE email = ?").get(email)) {
      return res.status(409).json({ error: "El correo electrónico ya está registrado" });
    }
    try {
      const passwordHash = await bcrypt.hash(data.password, 12);
      const id = db.transaction(() => {
        const result = db.prepare(`
          INSERT INTO users (nombres, apellidos, telefono, email, password_hash, is_active)
          VALUES (?, ?, ?, ?, ?, ?)
        `).run(data.nombres, data.apellidos, data.telefono || null, email, passwordHash, data.is_active ? 1 : 0);
        setUserRoles(result.lastInsertRowid, data.roles, req.user.id);
        return Number(result.lastInsertRowid);
      })();
      res.status(201).json({ message: "Usuario creado", user: getUserRecord(id) });
    } catch (error) {
      console.error("Error al crear usuario:", error);
      res.status(500).json({ error: "No se pudo crear el usuario" });
    }
  });

  app.put("/api/admin/users/:id", authRequired, requireRole("ADMINISTRADOR"), async (req, res) => {
    const userId = parseUserId(req.params.id);
    if (!userId) return res.status(400).json({ error: "Identificador de usuario inválido" });
    const existing = getUserRecord(userId);
    if (!existing) return res.status(404).json({ error: "Usuario no encontrado" });

    const parsed = adminUserUpdateSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({ error: "Datos inválidos", fields: parsed.error.flatten().fieldErrors });
    }
    const data = parsed.data;
    const email = data.email.toLowerCase();
    const conflict = db.prepare("SELECT id FROM users WHERE email = ? AND id <> ?").get(email, userId);
    if (conflict) return res.status(409).json({ error: "El correo electrónico ya está registrado" });
    if (wouldRemoveLastActiveAdmin(userId, data.roles, data.is_active)) {
      return res.status(409).json({ error: "No se puede retirar o desactivar el último administrador activo" });
    }

    try {
      const passwordHash = data.password ? await bcrypt.hash(data.password, 12) : null;
      db.transaction(() => {
        db.prepare(`
          UPDATE users
          SET nombres = ?, apellidos = ?, telefono = ?, email = ?, is_active = ?, updated_at = datetime('now')
          WHERE id = ?
        `).run(data.nombres, data.apellidos, data.telefono || null, email, data.is_active ? 1 : 0, userId);
        if (passwordHash) {
          db.prepare("UPDATE users SET password_hash = ?, updated_at = datetime('now') WHERE id = ?").run(passwordHash, userId);
        }
        setUserRoles(userId, data.roles, req.user.id);
        if (!data.is_active) {
          db.prepare("UPDATE user_sessions SET revoked_at = datetime('now') WHERE user_id = ? AND revoked_at IS NULL").run(userId);
        }
      })();
      res.json({ message: "Usuario actualizado", user: getUserRecord(userId) });
    } catch (error) {
      console.error("Error al actualizar usuario:", error);
      res.status(500).json({ error: "No se pudo actualizar el usuario" });
    }
  });

  app.put("/api/admin/users/:id/roles", authRequired, requireRole("ADMINISTRADOR"), (req, res) => {
    const parsed = roleAssignmentSchema.safeParse(req.body);
    if (!parsed.success) {
      return res.status(400).json({
        error: "Roles inválidos",
        fields: parsed.error.flatten().fieldErrors
      });
    }

    const userId = parseUserId(req.params.id);
    if (!userId) return res.status(400).json({ error: "Identificador de usuario inválido" });
    const target = getUserRecord(userId);
    if (!target) return res.status(404).json({ error: "Usuario no encontrado" });
    if (wouldRemoveLastActiveAdmin(userId, parsed.data.roles, Boolean(target.is_active))) {
      return res.status(409).json({ error: "No se puede retirar el último rol de administrador activo" });
    }

    db.transaction(() => { setUserRoles(userId, parsed.data.roles, req.user.id); })();
    res.json({ message: "Roles actualizados", roles: parsed.data.roles });
  });

  app.delete("/api/admin/users/:id", authRequired, requireRole("ADMINISTRADOR"), (req, res) => {
    const userId = parseUserId(req.params.id);
    if (!userId) return res.status(400).json({ error: "Identificador de usuario inválido" });
    const target = getUserRecord(userId);
    if (!target) return res.status(404).json({ error: "Usuario no encontrado" });
    if (userId === req.user.id) {
      return res.status(409).json({ error: "No puedes eliminar tu propia cuenta mientras la sesión está activa" });
    }
    if (wouldRemoveLastActiveAdmin(userId, [], false)) {
      return res.status(409).json({ error: "No se puede eliminar el último administrador activo" });
    }
    db.prepare("DELETE FROM users WHERE id = ?").run(userId);
    res.json({ message: "Usuario eliminado" });
  });

  app.use(express.static(path.join(__dirname, "..", "..", "frontend", "public")));

  app.use((req, res, next) => {
    if (req.path.startsWith("/api/")) return res.status(404).json({ error: "Ruta no encontrada" });
    next();
  });

  app.set("db", db);
  app.set("mailerPromise", mailerPromise);
  return app;
}

module.exports = { createApp };
