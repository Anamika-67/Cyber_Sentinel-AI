window.loadUsersAndAdmin = async function () {
  const users = await CyberAPI.getUsers();
  document.getElementById("users-tbody").innerHTML = users.map(u =>
    `<tr><td>${u.full_name}</td><td>${u.email}</td><td><span class="tag tag-low">${u.role.toUpperCase()}</span></td><td>Verified</td></tr>`
  ).join("");

  document.getElementById("admin-tbody").innerHTML = users.map(u => `
    <tr>
      <td>${u.full_name}</td>
      <td>${u.email}</td>
      <td>${u.role}</td>
      <td>
        <select onchange="changeUserRole(${u.id}, this.value)" style="margin:0; width:auto; padding:0.3rem;">
          <option value="analyst" ${u.role === "analyst" ? "selected" : ""}>Analyst</option>
          <option value="admin" ${u.role === "admin" ? "selected" : ""}>Admin</option>
        </select>
      </td>
    </tr>`).join("");
};

window.changeUserRole = async (id, role) => {
  await CyberAPI.updateRole(id, role);
  window.loadUsersAndAdmin();
};

document.addEventListener("DOMContentLoaded", () => {
  document.getElementById("form-chat").addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = document.getElementById("chat-input");
    const msg = input.value.trim();
    if (!msg) return;
    const box = document.getElementById("chat-messages");
    box.innerHTML += `<div class="chat-msg user">${msg}</div>`;
    input.value = "";
    const res = await CyberAPI.sendChat(msg);
    box.innerHTML += `<div class="chat-msg bot">${res.reply}</div>`;
    box.scrollTop = box.scrollHeight;
  });

  document.getElementById("form-settings").addEventListener("submit", (e) => {
    e.preventDefault();
    const user = JSON.parse(localStorage.getItem("cs_user") || "{}");
    const name = document.getElementById("set-name").value;
    user.name = name;
    localStorage.setItem("cs_user", JSON.stringify(user));
    document.getElementById("user-display").textContent = name;
    alert("Settings saved.");
  });
});
