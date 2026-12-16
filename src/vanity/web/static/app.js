// Shared page behaviour: sign-out (a POST with the CSRF header).
"use strict";

(function () {
  const logout = document.getElementById("logout");
  if (!logout) return;
  logout.addEventListener("click", async () => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    await fetch("/logout", {
      method: "POST",
      credentials: "same-origin",
      headers: { "X-CSRF-Token": meta ? meta.content : "" },
    });
    window.location.assign("/login");
  });
})();
