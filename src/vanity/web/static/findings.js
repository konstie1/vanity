// The history page: notes, "used" marks, deletion, and showing / exporting keys.
// Keys are opened here with the password (vault.js) and never sent anywhere: the server gives
// only ciphertext, the export is a file made in this page (Blob), not a download from the server.
"use strict";

(function () {
  const table = document.getElementById("findings");
  if (!table) return;
  const SHOW_SECONDS = 60;
  const unlock = document.getElementById("unlock");
  const unlockForm = document.getElementById("unlock-form");
  const unlockTitle = document.getElementById("unlock-title");
  const exportWarning = document.getElementById("export-warning");
  const formatSelect = document.getElementById("export-format");
  const MESSAGES = {
    wrong_password: "Неверный пароль.",
    address_mismatch: "Шифр не соответствует адресу — ключ не показан.",
    unreadable: "Находку не открыть этим ключом аккаунта.",
    bad_finding: "Находка повреждена.",
    unsupported: "Этот формат появится в следующей версии.",
    no_memory: "Браузеру не хватило памяти для пароля (нужно 256 МиБ). Закройте лишние вкладки.",
    kdf_failed: "Не удалось посчитать ключ из пароля.",
  };
  let pending = null; // {purpose, ids}
  const shown = new Map(); // row id → timer

  function csrf() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.content : "";
  }

  async function post(url, body) {
    const response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
      body: JSON.stringify(body),
    });
    let data = {};
    try { data = await response.json(); } catch (_) { data = {}; }
    if (!response.ok) throw new Error(data.error || "Не получилось, обновите страницу.");
    return data;
  }

  async function getJson(url) {
    const response = await fetch(url, { credentials: "same-origin" });
    if (!response.ok) throw new Error("Не получилось, обновите страницу.");
    return response.json();
  }

  const unhex = (text) => window.sodium.from_hex(text);

  function rowOf(element) {
    return element.closest("tr[data-id]");
  }

  // --- notes, marks, deletion ---

  table.addEventListener("change", async (event) => {
    const tr = rowOf(event.target);
    if (!tr) return;
    try {
      if (event.target.classList.contains("note")) {
        await post(`/findings/${tr.dataset.id}/note`, { note: event.target.value });
      } else if (event.target.classList.contains("used")) {
        await post(`/findings/${tr.dataset.id}/used`, { used: event.target.checked });
      }
    } catch (error) {
      window.alert(error.message);
    }
  });

  table.addEventListener("click", async (event) => {
    const tr = rowOf(event.target);
    if (!tr) return;
    if (event.target.classList.contains("delete")) {
      const ok = window.confirm(
        `Удалить ${tr.dataset.address}?\n\nЗашифрованный ключ будет стёрт навсегда: ` +
        "если вы его не экспортировали, восстановить его нельзя.");
      if (!ok) return;
      try {
        await post(`/findings/${tr.dataset.id}/delete`, { address: tr.dataset.address });
        hide(tr);
        tr.remove();
      } catch (error) {
        window.alert(error.message);
      }
    } else if (event.target.classList.contains("show")) {
      ask("show", [Number(tr.dataset.id)]);
    }
  });

  const selectAll = document.getElementById("select-all");
  selectAll.addEventListener("change", () => {
    for (const box of table.querySelectorAll("input.pick")) box.checked = selectAll.checked;
  });

  function picked(all) {
    return Array.from(table.querySelectorAll("input.pick"))
      .filter((box) => all || box.checked)
      .map((box) => Number(rowOf(box).dataset.id));
  }

  document.getElementById("export-selected").addEventListener("click", () => {
    const ids = picked(false);
    if (ids.length === 0) { window.alert("Отметьте находки для экспорта."); return; }
    ask("export", ids);
  });
  document.getElementById("export-all").addEventListener("click", () => {
    const ids = picked(true);
    if (ids.length > 0) ask("export", ids);
  });

  // --- the password panel ---

  function ask(purpose, ids) {
    pending = { purpose, ids };
    unlockTitle.textContent = purpose === "show" ? "Показать ключ" : `Экспорт: ${ids.length}`;
    exportWarning.hidden = purpose !== "export";
    status("");
    unlock.hidden = false;
    unlockForm.elements.password.focus();
  }

  function closePanel() {
    unlockForm.reset();
    unlock.hidden = true;
    pending = null;
  }

  function status(text, error) {
    const node = unlockForm.querySelector(".status");
    node.textContent = text;
    node.className = error ? "status error" : "status";
  }

  document.getElementById("unlock-cancel").addEventListener("click", closePanel);

  unlockForm.addEventListener("submit", async (event) => {
    event.preventDefault();
    if (!pending) return;
    const password = unlockForm.elements.password.value;
    unlockForm.elements.password.value = "";
    const { purpose, ids } = pending;
    const button = document.getElementById("unlock-go");
    button.disabled = true;
    try {
      const opened = await open(password, purpose, ids);
      if (purpose === "show") {
        for (const entry of opened) reveal(entry);
      } else {
        download(opened);
      }
      closePanel();
    } catch (error) {
      const code = error && error.code;
      status(MESSAGES[code] || error.message || "Не получилось.", true);
    } finally {
      button.disabled = false;
    }
  });

  // Derives the wrap key, opens the account key, then each finding; formats the keys and wipes
  // every byte array on the way. The formatted texts are strings, which JavaScript cannot wipe:
  // they live only until the page drops them.
  async function open(password, purpose, ids) {
    const sodium = window.sodium;
    await sodium.ready;
    const vault = window.vanityVault;
    const exporter = window.vanityExport;
    const account = await getJson("/account/key");
    status("Считаю ключ из пароля (несколько секунд)…");
    await new Promise((resolve) => requestAnimationFrame(() => setTimeout(resolve, 0)));
    const keys = vault.deriveKeys(
      sodium, password, unhex(account.salt), account.opslimit, account.memlimit);
    sodium.memzero(keys.authKey);
    const publicKey = unhex(account.public_key);
    let secretKey;
    try {
      secretKey = vault.unwrapSecretKey(
        sodium, keys.wrapKey, account.login, publicKey, unhex(account.wrapped));
    } finally {
      sodium.memzero(keys.wrapKey);
    }
    try {
      const answer = await post("/findings/sealed", { ids, purpose });
      return answer.findings.map((item) => {
        const finding = vault.openFinding(
          sodium, publicKey, secretKey, unhex(item.sealed), item.address);
        try {
          const text = exporter.formatKey(sodium, item.format, finding);
          return {
            id: item.id, network: item.network, format: item.format, address: item.address,
            note: item.note, createdAt: item.created_at, ...text,
          };
        } finally {
          sodium.memzero(finding.key);
        }
      });
    } finally {
      sodium.memzero(secretKey);
    }
  }

  // --- showing ---

  function reveal(entry) {
    const tr = table.querySelector(`tr[data-id="${entry.id}"]`);
    if (!tr) return;
    hide(tr);
    const box = tr.querySelector(".key");
    const label = entry.keyFormat === "wif" ? "WIF" : "hex";
    let left = SHOW_SECONDS;
    const draw = () => {
      box.textContent = `${label}: ${entry.key}` +
        (entry.import && entry.import !== entry.key ? `\nимпорт: ${entry.import}` : "") +
        `\nскроется через ${left} с`;
    };
    draw();
    box.hidden = false;
    const timer = setInterval(() => {
      left -= 1;
      if (left <= 0) hide(tr); else draw();
    }, 1000);
    shown.set(tr.dataset.id, timer);
  }

  function hide(tr) {
    const timer = shown.get(tr.dataset.id);
    if (timer !== undefined) clearInterval(timer);
    shown.delete(tr.dataset.id);
    const box = tr.querySelector(".key");
    box.textContent = "";
    box.hidden = true;
  }

  function hideAll() {
    for (const tr of table.querySelectorAll("tr[data-id]")) hide(tr);
    closePanel();
  }

  // Leaving the page or switching away hides every key at once.
  document.addEventListener("visibilitychange", () => {
    if (document.visibilityState === "hidden") hideAll();
  });
  window.addEventListener("pagehide", hideAll);

  // --- export ---

  function download(entries) {
    const json = formatSelect.value === "json";
    const text = json ? window.vanityExport.toJson(entries) : window.vanityExport.toCsv(entries);
    const blob = new Blob([text], { type: json ? "application/json" : "text/csv" });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `vanity-keys-${new Date().toISOString().slice(0, 10)}.${json ? "json" : "csv"}`;
    document.body.append(link);
    link.click();
    link.remove();
    setTimeout(() => URL.revokeObjectURL(url), 1000);
  }
})();
