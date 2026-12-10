async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: { "Content-Type": "application/json", ...(options.headers || {}) }
  });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) {
    if (data.fields) {
      const messages = Object.values(data.fields).flat();
      throw new Error(messages.join(" "));
    }
    throw new Error(data.error || "Ocurrió un error");
  }
  return data;
}

function setMessage(id, text, success = false) {
  const element = document.getElementById(id);
  if (!element) return;
  element.textContent = text;
  element.className = `message${success ? " success" : ""}`;
}

const registerForm = document.getElementById("registerForm");
if (registerForm) {
  registerForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    setMessage("registerMessage", "Creando cuenta...");
    const values = Object.fromEntries(new FormData(registerForm).entries());
    try {
      const data = await api("/api/register", { method: "POST", body: JSON.stringify(values) });
      if (data.previewUrl) sessionStorage.setItem("emailPreview", data.previewUrl);
      window.location.href = "/notificacion.html";
    } catch (error) {
      setMessage("registerMessage", error.message);
    }
  });
}

const previewLink = document.getElementById("emailPreview");
if (previewLink) {
  const preview = sessionStorage.getItem("emailPreview");
  if (preview) {
    previewLink.href = preview;
    previewLink.classList.remove("hidden");
  }
}

const loginForm = document.getElementById("loginForm");
if (loginForm) {
  loginForm.onsubmit = async (event) => {
    event.preventDefault();
    setMessage("loginMessage", "");
    const values = Object.fromEntries(new FormData(loginForm).entries());
    try {
      await api("/api/login", { method: "POST", body: JSON.stringify(values) });
      window.location.href = "/dashboard.html";
    } catch (error) {
      setMessage("loginMessage", error.message);
    }
  };
}

const activationMessage = document.getElementById("activationMessage");
if (activationMessage) {
  const token = new URLSearchParams(window.location.search).get("token");
  if (!token) {
    setMessage("activationMessage", "Token de activación inválido");
  } else {
    api(`/api/activate/${encodeURIComponent(token)}`)
      .then((data) => {
        setMessage("activationMessage", data.message, true);
        document.getElementById("activationLogin")?.classList.remove("hidden");
      })
      .catch((error) => setMessage("activationMessage", error.message));
  }
}

if (window.location.pathname.endsWith("/dashboard.html")) {
  const roleLabels = { ADMINISTRADOR: "Administrador", BODEGA: "Bodega", VENTAS: "Ventas" };
  let usersCache = [];

  function addCell(row, value) {
    const cell = document.createElement("td");
    cell.textContent = value;
    row.appendChild(cell);
    return cell;
  }

  function selectedRoles() {
    return Array.from(document.getElementById("userRoles").selectedOptions, (o) => o.value);
  }

  function setRolesSelection(roles) {
    Array.from(document.getElementById("userRoles").options).forEach((o) => { o.selected = roles.includes(o.value); });
  }

  function resetForm() {
    document.getElementById("userId").value = "";
    document.getElementById("userForm").reset();
    document.getElementById("userActive").value = "true";
    setRolesSelection([]);
    document.getElementById("userPassword").required = true;
    document.getElementById("passwordHint").textContent = "(mín. 12, mayúscula, minúscula, número y símbolo)";
    document.getElementById("saveUserBtn").textContent = "Crear usuario";
  }

  function openForm(user) {
    const form = document.getElementById("userForm");
    form.classList.remove("hidden");
    if (user) {
      document.getElementById("userId").value = String(user.id);
      document.getElementById("userNombres").value = user.nombres || "";
      document.getElementById("userApellidos").value = user.apellidos || "";
      document.getElementById("userEmail").value = user.email || "";
      document.getElementById("userTelefono").value = user.telefono || "";
      document.getElementById("userActive").value = user.is_active ? "true" : "false";
      document.getElementById("userPassword").value = "";
      document.getElementById("userPassword").required = false;
      document.getElementById("passwordHint").textContent = "(dejar en blanco para no cambiar)";
      document.getElementById("saveUserBtn").textContent = "Actualizar usuario";
      setRolesSelection(user.roles || []);
    } else {
      resetForm();
    }
    form.scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  async function loadAdminUsers() {
    const { users } = await api("/api/admin/users");
    usersCache = users;
    const body = document.getElementById("adminUsersBody");
    body.replaceChildren();
    users.forEach((user) => {
      const row = document.createElement("tr");
      addCell(row, `${user.nombres} ${user.apellidos}`);
      addCell(row, user.email);
      addCell(row, user.is_active ? "Activa" : "Inactiva");
      addCell(row, (user.roles || []).map((r) => roleLabels[r] || r).join(", ") || "Sin rol");
      const actions = document.createElement("td");
      actions.className = "actions-cell";
      const edit = document.createElement("button");
      edit.type = "button";
      edit.className = "small-button";
      edit.dataset.editUser = String(user.id);
      edit.textContent = "Editar";
      const del = document.createElement("button");
      del.type = "button";
      del.className = "small-button danger-btn";
      del.dataset.deleteUser = String(user.id);
      del.textContent = "Eliminar";
      actions.append(edit, del);
      row.appendChild(actions);
      body.appendChild(row);
    });
  }

  document.getElementById("newUserBtn")?.addEventListener("click", () => { setMessage("dashboardMessage", ""); openForm(null); });
  document.getElementById("cancelUserBtn")?.addEventListener("click", () => {
    document.getElementById("userForm").classList.add("hidden");
    resetForm();
    setMessage("dashboardMessage", "");
  });

  document.getElementById("userForm")?.addEventListener("submit", async (event) => {
    event.preventDefault();
    const id = document.getElementById("userId").value;
    const payload = {
      nombres: document.getElementById("userNombres").value.trim(),
      apellidos: document.getElementById("userApellidos").value.trim(),
      email: document.getElementById("userEmail").value.trim(),
      telefono: document.getElementById("userTelefono").value.trim(),
      is_active: document.getElementById("userActive").value === "true",
      roles: selectedRoles()
    };
    const password = document.getElementById("userPassword").value;
    if (password) payload.password = password;
    const saveBtn = document.getElementById("saveUserBtn");
    saveBtn.disabled = true;
    setMessage("dashboardMessage", id ? "Actualizando usuario..." : "Creando usuario...");
    try {
      if (id) {
        await api(`/api/admin/users/${encodeURIComponent(id)}`, { method: "PUT", body: JSON.stringify(payload) });
        setMessage("dashboardMessage", "Usuario actualizado.", true);
      } else {
        if (!payload.password) throw new Error("La contraseña es obligatoria para crear un usuario");
        await api("/api/admin/users", { method: "POST", body: JSON.stringify(payload) });
        setMessage("dashboardMessage", "Usuario creado.", true);
      }
      document.getElementById("userForm").classList.add("hidden");
      resetForm();
      await loadAdminUsers();
    } catch (error) {
      setMessage("dashboardMessage", error.message);
    } finally {
      saveBtn.disabled = false;
    }
  });

  document.getElementById("adminUsersBody")?.addEventListener("click", async (event) => {
    const editBtn = event.target.closest("[data-edit-user]");
    if (editBtn) {
      const user = usersCache.find((u) => String(u.id) === editBtn.dataset.editUser);
      if (user) { setMessage("dashboardMessage", ""); openForm(user); }
      return;
    }
    const deleteBtn = event.target.closest("[data-delete-user]");
    if (!deleteBtn) return;
    const user = usersCache.find((u) => String(u.id) === deleteBtn.dataset.deleteUser);
    if (!user) return;
    if (!window.confirm(`Eliminar a ${user.nombres} ${user.apellidos} (${user.email})? Esta acción no se puede deshacer.`)) return;
    deleteBtn.disabled = true;
    setMessage("dashboardMessage", "Eliminando usuario...");
    try {
      await api(`/api/admin/users/${encodeURIComponent(user.id)}`, { method: "DELETE" });
      setMessage("dashboardMessage", "Usuario eliminado.", true);
      await loadAdminUsers();
    } catch (error) {
      setMessage("dashboardMessage", error.message);
      deleteBtn.disabled = false;
    }
  });

  async function loadDashboard() {
    const { user, modules } = await api("/api/dashboard");
    document.getElementById("welcomeTitle").textContent = `Bienvenido, ${user.nombres}`;
    const roles = user.roles.map((role) => roleLabels[role] || role);
    document.getElementById("roleSummary").textContent = roles.length
      ? `Roles: ${roles.join(", ")}`
      : "Tu cuenta aún no tiene un rol asignado. Contacta al administrador.";

    const cards = document.getElementById("moduleCards");
    cards.replaceChildren();
    modules.filter((module) => module.available).forEach((module) => {
      const card = document.createElement("article");
      const title = document.createElement("strong");
      title.textContent = module.title;
      const status = document.createElement("span");
      status.textContent = module.implemented ? "Disponible" : "Pendiente de implementar";
      card.append(title, status);
      cards.appendChild(card);
    });

    if (user.roles.includes("ADMINISTRADOR")) {
      document.getElementById("adminUsers").classList.remove("hidden");
      await loadAdminUsers();
    }
  }

  loadDashboard().catch(() => { window.location.href = "/login.html"; });
}

document.getElementById("logoutButton")?.addEventListener("click", async () => {
  try {
    await api("/api/logout", { method: "POST", body: "{}" });
  } finally {
    window.location.href = "/login.html";
  }
});
