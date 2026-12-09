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
  const roleLabels = {
    ADMINISTRADOR: "Administrador",
    BODEGA: "Bodega",
    VENTAS: "Ventas"
  };
  const roleOptions = ["ADMINISTRADOR", "BODEGA", "VENTAS"];

  function addCell(row, value) {
    const cell = document.createElement("td");
    cell.textContent = value;
    row.appendChild(cell);
    return cell;
  }

  async function loadAdminUsers() {
    const { users } = await api("/api/admin/users");
    const body = document.getElementById("adminUsersBody");
    body.replaceChildren();

    users.forEach((user) => {
      const row = document.createElement("tr");
      addCell(row, `${user.nombres} ${user.apellidos} (${user.email})`);
      addCell(row, user.is_active ? "Activa" : "Pendiente");
      const rolesCell = document.createElement("td");
      const select = document.createElement("select");
      select.multiple = true;
      select.id = `roles-${user.id}`;
      select.setAttribute("aria-label", `Roles de ${user.email}`);
      roleOptions.forEach((role) => {
        const option = document.createElement("option");
        option.value = role;
        option.textContent = roleLabels[role];
        option.selected = user.roles.includes(role);
        select.appendChild(option);
      });
      rolesCell.appendChild(select);
      row.appendChild(rolesCell);

      const actionCell = document.createElement("td");
      const save = document.createElement("button");
      save.type = "button";
      save.className = "small-button";
      save.dataset.saveRoles = String(user.id);
      save.textContent = "Guardar";
      actionCell.appendChild(save);
      row.appendChild(actionCell);
      body.appendChild(row);
    });
  }

  document.getElementById("adminUsersBody")?.addEventListener("click", async (event) => {
    const button = event.target.closest("[data-save-roles]");
    if (!button) return;
    const id = button.dataset.saveRoles;
    const select = document.getElementById(`roles-${id}`);
    const roles = Array.from(select.selectedOptions, (option) => option.value);
    button.disabled = true;
    setMessage("dashboardMessage", "Guardando permisos...");
    try {
      await api(`/api/admin/users/${id}/roles`, {
        method: "PUT",
        body: JSON.stringify({ roles })
      });
      setMessage("dashboardMessage", "Roles actualizados.", true);
      await loadAdminUsers();
    } catch (error) {
      setMessage("dashboardMessage", error.message);
    } finally {
      button.disabled = false;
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
