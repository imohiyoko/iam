// 運営者の画面の入り口（ADR 0145）。ログインと判定はサーバー（BFF と管理 API）がする。ここは表示だけ。
"use strict";
(function () {
  var status = document.getElementById("status");
  function toLogin() {
    location.assign("auth/login?return_to=" + encodeURIComponent(location.pathname));
  }
  fetch("session", { headers: { Accept: "application/json" }, credentials: "same-origin" })
    .then(function (r) {
      if (r.status === 401) { toLogin(); return null; }
      if (!r.ok) { throw new Error(String(r.status)); }
      return r.json();
    })
    .then(function (s) {
      if (!s) { return; }
      document.getElementById("email").textContent = s.email || s.sub;
      document.getElementById("who").hidden = false;
      document.getElementById("ready").hidden = false;
      status.hidden = true;
    })
    .catch(function () { status.textContent = "読み込めませんでした。時間をおいてお試しください。"; });
  document.getElementById("logout").addEventListener("click", function () {
    fetch("auth/logout", { method: "POST", credentials: "same-origin" }).then(function (r) {
      if (r.ok) { location.assign(location.pathname); } else { status.hidden = false; status.textContent = "ログアウトできませんでした。"; }
    });
  });
})();
