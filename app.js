const $ = id => document.getElementById(id);
let csrf = "";
let currentUser = null;

async function api(url, options = {}) {
  const headers = { "Content-Type": "application/json", ...(options.headers || {}) };
  if (options.method && options.method !== "GET") headers["X-CSRF-Token"] = csrf;
  const response = await fetch(url, { ...options, headers, credentials: "same-origin" });
  const data = await response.json().catch(() => ({}));
  if (!response.ok) throw new Error(data.error || "Something went wrong.");
  if (data.csrfToken) csrf = data.csrfToken;
  return data;
}
async function refreshCsrf() {
  const data = await api("/api/csrf");
  csrf = data.token;
}
function show(which) {
  $("splash").classList.add("hidden");
  $("auth").classList.add("hidden");
  $("dashboard").classList.add("hidden");
  $(which).classList.remove("hidden");
}
function panel(which) {
  $("loginPanel").classList.toggle("hidden", which !== "login");
  $("registerPanel").classList.toggle("hidden", which !== "register");
  $("loginMsg").textContent = "";
  $("regMsg").textContent = "";
}
function message(id, text, good = false) {
  $(id).textContent = text;
  $(id).classList.toggle("ok", good);
}
function enterDashboard(user) {
  currentUser = user;
  $("hello").textContent = `Welcome, ${user.name}!`;
  $("navName").textContent = user.email;
  $("adminTile").hidden = user.role !== "admin";
  $("adminPanel").hidden = true;
  show("dashboard");
}
$("toRegister").addEventListener("click", () => panel("register"));
$("toLogin").addEventListener("click", () => panel("login"));
document.querySelectorAll(".show").forEach(button => button.addEventListener("click", () => {
  const input = $(button.dataset.for);
  input.type = input.type === "password" ? "text" : "password";
  button.textContent = input.type === "password" ? "Show" : "Hide";
}));
$("forgot").addEventListener("click", () => {
  message("loginMsg", "Password reset by email is not configured yet. Contact your website administrator for help.");
});
$("registerForm").addEventListener("submit", async event => {
  event.preventDefault();
  message("regMsg", "Creating your account...");
  try {
    const data = await api("/api/register", {
      method: "POST",
      body: JSON.stringify({
        name: $("regName").value.trim(),
        email: $("regEmail").value.trim(),
        password: $("regPassword").value
      })
    });
    message("regMsg", data.message, true);
    $("loginEmail").value = $("regEmail").value.trim();
    $("registerForm").reset();
    setTimeout(() => panel("login"), 900);
  } catch (err) { message("regMsg", err.message); }
});
$("loginForm").addEventListener("submit", async event => {
  event.preventDefault();
  message("loginMsg", "Signing in...");
  try {
    const data = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({ email: $("loginEmail").value.trim(), password: $("loginPassword").value })
    });
    csrf = data.csrfToken;
    enterDashboard(data.user);
    $("loginPassword").value = "";
  } catch (err) { message("loginMsg", err.message); }
});
$("logout").addEventListener("click", async () => {
  try { await api("/api/logout", { method: "POST", body: "{}" }); } catch (_) {}
  currentUser = null;
  await refreshCsrf();
  panel("login");
  show("auth");
});
$("openAdmin").addEventListener("click", loadUsers);
$("closeAdmin").addEventListener("click", () => { $("adminPanel").hidden = true; });
async function loadUsers() {
  $("adminPanel").hidden = false;
  $("usersList").textContent = "Loading accounts...";
  try {
    const data = await api("/api/admin/users");
    $("usersList").replaceChildren();
    data.users.forEach(user => {
      const row = document.createElement("div");
      row.className = "user-row";
      const info = document.createElement("div");
      const name = document.createElement("strong");
      name.textContent = user.name;
      const details = document.createElement("small");
      details.textContent = `${user.email} · ${user.role} · ${user.active ? "Active" : "Inactive"}`;
      info.append(name, details);
      row.append(info);
      if (user.role === "user") {
        const button = document.createElement("button");
        button.textContent = user.active ? "Deactivate" : "Activate";
        if (user.active) button.className = "danger";
        button.addEventListener("click", async () => {
          try {
            await api(`/api/admin/users/${user.id}/status`, {
              method: "PATCH", body: JSON.stringify({ active: !user.active })
            });
            await loadUsers();
          } catch (err) { alert(err.message); }
        });
        row.append(button);
      }
      $("usersList").append(row);
    });
    if (!data.users.length) $("usersList").textContent = "No accounts have registered yet.";
  } catch (err) { $("usersList").textContent = err.message; }
}
async function start() {
  await refreshCsrf();
  setTimeout(async () => {
    try {
      const data = await api("/api/me");
      enterDashboard(data.user);
    } catch (_) {
      panel("login");
      show("auth");
    }
  }, 2800);
}
start().catch(err => {
  console.error(err);
  setTimeout(() => { panel("login"); show("auth"); }, 2800);
});
