const fs = require("fs");
const os = require("os");
const path = require("path");
const crypto = require("crypto");
const bcrypt = require("bcryptjs");
const request = require("supertest");
const { createDatabase } = require("../src/database");
const { createApp } = require("../src/app");

process.env.JWT_SECRET = "clave-de-prueba-no-usar-en-produccion";
process.env.APP_URL = "http://localhost:3000";
process.env.ACTIVATION_TOKEN_TTL_MINUTES = "60";

let db;
let app;
let tempDir;

const validUser = {
  nombres: "Ana",
  apellidos: "Mora",
  telefono: "+593 999 123 456",
  email: "ana@example.com",
  password: "Segura12345!",
  confirmPassword: "Segura12345!"
};

const mailerPromise = Promise.resolve({
  delivery: "smtp",
  transporter: { sendMail: async () => ({}) }
});

beforeEach(() => {
  tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "powermedical-"));
  db = createDatabase(path.join(tempDir, "test.db"));
  app = createApp({ db, mailerPromise });
});

afterEach(() => {
  db.close();
  fs.rmSync(tempDir, { recursive: true, force: true });
});

async function register(user = validUser) {
  return request(app).post("/api/register").send(user);
}

async function activateLastToken() {
  const row = db.prepare("SELECT token_hash FROM activation_tokens ORDER BY id DESC LIMIT 1").get();
  const rawToken = crypto.randomBytes(32).toString("hex");
  db.prepare("UPDATE activation_tokens SET token_hash = ? WHERE token_hash = ?")
    .run(crypto.createHash("sha256").update(rawToken).digest("hex"), row.token_hash);
  return rawToken;
}

async function createActivatedUser(user = validUser) {
  const registration = await register(user);
  if (registration.status !== 201) throw new Error(`Registration failed: ${registration.status}`);
  const token = await activateLastToken();
  const activation = await request(app).get(`/api/activate/${token}`);
  if (activation.status !== 200) throw new Error(`Activation failed: ${activation.status}`);
}

function assignRole(email, role) {
  const user = db.prepare("SELECT id FROM users WHERE email = ?").get(email);
  const roleRow = db.prepare("SELECT id FROM roles WHERE name = ?").get(role);
  db.prepare("INSERT INTO user_roles (user_id, role_id) VALUES (?, ?)").run(user.id, roleRow.id);
}

async function login(email, password = validUser.password) {
  return request(app).post("/api/login").send({ email, password });
}

describe("PowerMedical - 14 casos de prueba", () => {
  it("1. Registro con datos válidos crea la cuenta", async () => {
    const response = await register();
    expect(response.status).toBe(201);
    expect(db.prepare("SELECT email, is_active FROM users WHERE email = ?").get(validUser.email).is_active).toBe(0);
  });

  it("2. Registro con campos obligatorios vacíos lo rechaza", async () => {
    const response = await request(app).post("/api/register").send({
      nombres: "", apellidos: "", email: "", password: "", confirmPassword: ""
    });
    expect(response.status).toBe(400);
  });

  it("3. Registro con correo duplicado lo rechaza", async () => {
    expect((await register()).status).toBe(201);
    expect((await register()).status).toBe(409);
  });

  it("4. Registro con contraseña insegura lo rechaza", async () => {
    const response = await register({ ...validUser, password: "123456", confirmPassword: "123456" });
    expect(response.status).toBe(400);
  });

  it("5. Contraseñas que no coinciden son rechazadas", async () => {
    const response = await register({ ...validUser, confirmPassword: "Otra123!" });
    expect(response.status).toBe(400);
  });

  it("6. Genera y envía el correo de activación", async () => {
    const response = await register();
    expect(response.status).toBe(201);
    expect(db.prepare("SELECT COUNT(*) AS count FROM activation_tokens").get().count).toBe(1);
  });

  it("7. Inicio de sesión sin activar deniega el acceso", async () => {
    await register();
    const response = await request(app).post("/api/login").send({ email: validUser.email, password: validUser.password });
    expect(response.status).toBe(403);
  });

  it("8. Activación con token válido activa la cuenta", async () => {
    await register();
    const token = await activateLastToken();
    const response = await request(app).get(`/api/activate/${token}`);
    expect(response.status).toBe(200);
    expect(db.prepare("SELECT is_active FROM users WHERE email = ?").get(validUser.email).is_active).toBe(1);
  });

  it("9. Activación con token inválido o expirado la rechaza", async () => {
    const invalid = await request(app).get("/api/activate/no-existe");
    expect(invalid.status).toBe(400);
    await register();
    const token = await activateLastToken();
    db.prepare("UPDATE activation_tokens SET expires_at = datetime('now', '-1 minute')").run();
    expect((await request(app).get(`/api/activate/${token}`)).status).toBe(400);
  });

  it("10. Reutilización del token de activación la rechaza", async () => {
    await register();
    const token = await activateLastToken();
    expect((await request(app).get(`/api/activate/${token}`)).status).toBe(200);
    expect((await request(app).get(`/api/activate/${token}`)).status).toBe(400);
  });

  it("11. Inicio de sesión con credenciales correctas permite acceso", async () => {
    await register();
    const token = await activateLastToken();
    await request(app).get(`/api/activate/${token}`);
    const response = await request(app).post("/api/login").send({ email: validUser.email, password: validUser.password });
    expect(response.status).toBe(200);
    expect(response.headers["set-cookie"][0]).toContain("pm_session=");
  });

  it("12. Inicio de sesión con credenciales incorrectas lo deniega", async () => {
    await register();
    const token = await activateLastToken();
    await request(app).get(`/api/activate/${token}`);
    const response = await request(app).post("/api/login").send({ email: validUser.email, password: "Incorrecta123!" });
    expect(response.status).toBe(401);
  });

  it("13. Acceso a ruta protegida sin autenticación lo deniega", async () => {
    const response = await request(app).get("/api/me");
    expect(response.status).toBe(401);
    expect((await request(app).get("/api/dashboard")).status).toBe(401);
  });

  it("14. Cierre de sesión finaliza la sesión", async () => {
    await register();
    const token = await activateLastToken();
    await request(app).get(`/api/activate/${token}`);
    const login = await request(app).post("/api/login").send({ email: validUser.email, password: validUser.password });
    const cookie = login.headers["set-cookie"][0].split(";")[0];
    const response = await request(app).post("/api/logout").set("Cookie", cookie);
    expect(response.status).toBe(200);
    expect(response.headers["set-cookie"][0]).toContain("pm_session=;");
    expect((await request(app).get("/api/me").set("Cookie", cookie)).status).toBe(401);
  });

  it("15. Solo administradores pueden consultar y asignar roles", async () => {
    const admin = { ...validUser, email: "admin@example.com" };
    const staff = { ...validUser, email: "bodega@example.com" };
    await createActivatedUser(admin);
    assignRole(admin.email, "ADMINISTRADOR");
    await createActivatedUser(staff);

    const staffLogin = await login(staff.email);
    const staffCookie = staffLogin.headers["set-cookie"][0].split(";")[0];
    expect((await request(app).get("/api/admin/users").set("Cookie", staffCookie)).status).toBe(403);

    const adminLogin = await login(admin.email);
    const adminCookie = adminLogin.headers["set-cookie"][0].split(";")[0];
    const assignment = await request(app)
      .put(`/api/admin/users/${db.prepare("SELECT id FROM users WHERE email = ?").get(staff.email).id}/roles`)
      .set("Cookie", adminCookie)
      .send({ roles: ["BODEGA"] });
    expect(assignment.status).toBe(200);
    expect((await request(app).get("/api/admin/users").set("Cookie", adminCookie)).status).toBe(200);
    expect(db.prepare(`
      SELECT r.name FROM user_roles ur JOIN roles r ON r.id = ur.role_id
      JOIN users u ON u.id = ur.user_id WHERE u.email = ?
    `).get(staff.email).name).toBe("BODEGA");
    const dashboard = await request(app).get("/api/dashboard").set("Cookie", staffCookie);
    expect(dashboard.body.user.roles).toEqual(["BODEGA"]);
    expect(dashboard.body.modules.find((module) => module.id === "purchases").available).toBe(true);
    expect(dashboard.body.modules.find((module) => module.id === "users").available).toBe(false);
  });

  it("16. El sistema impide retirar el último administrador activo", async () => {
    const admin = { ...validUser, email: "admin@example.com" };
    await createActivatedUser(admin);
    assignRole(admin.email, "ADMINISTRADOR");
    const adminLogin = await login(admin.email);
    const cookie = adminLogin.headers["set-cookie"][0].split(";")[0];
    const id = db.prepare("SELECT id FROM users WHERE email = ?").get(admin.email).id;

    const response = await request(app)
      .put(`/api/admin/users/${id}/roles`)
      .set("Cookie", cookie)
      .send({ roles: [] });
    expect(response.status).toBe(409);
  });

  it("17. Guarda el hash bcrypt y nunca devuelve la contraseña", async () => {
    const response = await register();
    const stored = db.prepare("SELECT password_hash FROM users WHERE email = ?").get(validUser.email);

    expect(stored.password_hash).not.toBe(validUser.password);
    expect(await bcrypt.compare(validUser.password, stored.password_hash)).toBe(true);
    expect(response.body.password_hash).toBeUndefined();
  });

  it("18. Admin puede crear, listar, ver, actualizar y eliminar usuarios (CRUD)", async () => {
    const admin = { ...validUser, email: "admin@example.com" };
    await createActivatedUser(admin);
    assignRole(admin.email, "ADMINISTRADOR");
    const adminLogin = await login(admin.email);
    const cookie = adminLogin.headers["set-cookie"][0].split(";")[0];

    const created = await request(app)
      .post("/api/admin/users")
      .set("Cookie", cookie)
      .send({
        nombres: "Luis",
        apellidos: "Perez",
        telefono: "+593999000111",
        email: "luis@example.com",
        password: "Segura12345!",
        is_active: true,
        roles: ["VENTAS"]
      });
    expect(created.status).toBe(201);
    expect(created.body.user.email).toBe("luis@example.com");
    expect(created.body.user.roles).toEqual(["VENTAS"]);
    expect(created.body.user.password_hash).toBeUndefined();

    const list = await request(app).get("/api/admin/users").set("Cookie", cookie);
    expect(list.status).toBe(200);
    expect(list.body.users.some((u) => u.email === "luis@example.com")).toBe(true);

    const id = created.body.user.id;
    const detail = await request(app).get(`/api/admin/users/${id}`).set("Cookie", cookie);
    expect(detail.status).toBe(200);
    expect(detail.body.user.nombres).toBe("Luis");

    const updated = await request(app)
      .put(`/api/admin/users/${id}`)
      .set("Cookie", cookie)
      .send({
        nombres: "Luis A.",
        apellidos: "Perez",
        telefono: "",
        email: "luis@example.com",
        password: "",
        is_active: true,
        roles: ["BODEGA", "VENTAS"]
      });
    expect(updated.status).toBe(200);
    expect(updated.body.user.nombres).toBe("Luis A.");
    expect(updated.body.user.roles).toEqual(["BODEGA", "VENTAS"]);

    const loginUpdated = await request(app).post("/api/login").send({ email: "luis@example.com", password: "Segura12345!" });
    expect(loginUpdated.status).toBe(200);

    const removed = await request(app).delete(`/api/admin/users/${id}`).set("Cookie", cookie);
    expect(removed.status).toBe(200);
    expect(db.prepare("SELECT id FROM users WHERE email = ?").get("luis@example.com")).toBeUndefined();
  });

  it("19. CRUD admin valida permisos, duplicados y protecciones", async () => {
    const admin = { ...validUser, email: "admin@example.com" };
    const staff = { ...validUser, email: "staff@example.com" };
    await createActivatedUser(admin);
    assignRole(admin.email, "ADMINISTRADOR");
    await createActivatedUser(staff);

    const staffLogin = await login(staff.email);
    const staffCookie = staffLogin.headers["set-cookie"][0].split(";")[0];
    expect((await request(app).get("/api/admin/users").set("Cookie", staffCookie)).status).toBe(403);
    expect((await request(app).post("/api/admin/users").set("Cookie", staffCookie).send({
      nombres: "X", apellidos: "Y", telefono: "", email: "x@example.com", password: "Segura12345!", is_active: true, roles: []
    })).status).toBe(403);

    const adminLogin = await login(admin.email);
    const adminCookie = adminLogin.headers["set-cookie"][0].split(";")[0];
    const adminId = db.prepare("SELECT id FROM users WHERE email = ?").get(admin.email).id;
    const staffId = db.prepare("SELECT id FROM users WHERE email = ?").get(staff.email).id;

    const dup = await request(app).post("/api/admin/users").set("Cookie", adminCookie).send({
      nombres: "Otro", apellidos: "User", telefono: "", email: "staff@example.com", password: "Segura12345!", is_active: true, roles: []
    });
    expect(dup.status).toBe(409);

    expect((await request(app).delete(`/api/admin/users/${adminId}`).set("Cookie", adminCookie)).status).toBe(409);

    const deactivateLastAdmin = await request(app).put(`/api/admin/users/${adminId}`).set("Cookie", adminCookie).send({
      nombres: "Ana", apellidos: "Mora", telefono: "", email: "admin@example.com", password: "", is_active: false, roles: []
    });
    expect(deactivateLastAdmin.status).toBe(409);

    const badId = await request(app).get("/api/admin/users/abc").set("Cookie", adminCookie);
    expect(badId.status).toBe(400);

    const notFound = await request(app).delete("/api/admin/users/99999").set("Cookie", adminCookie);
    expect(notFound.status).toBe(404);

    const updateStaff = await request(app).put(`/api/admin/users/${staffId}`).set("Cookie", adminCookie).send({
      nombres: "Staff", apellidos: "Editado", telefono: "", email: "staff@example.com", password: "NuevaSegura123!", is_active: false, roles: ["BODEGA"]
    });
    expect(updateStaff.status).toBe(200);
    expect(updateStaff.body.user.is_active).toBe(0);
    expect((await request(app).get("/api/me").set("Cookie", staffCookie)).status).toBe(401);
    const loginNewPass = await request(app).post("/api/login").send({ email: "staff@example.com", password: "NuevaSegura123!" });
    expect(loginNewPass.status).toBe(403);
  });
});
