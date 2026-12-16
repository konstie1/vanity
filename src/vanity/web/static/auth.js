// Sign-in forms. The password stays in this page: only keys derived from it are sent.
"use strict";

(function () {
  const MESSAGES = {
    too_short: "Пароль короче 12 символов.",
    too_long: "Пароль слишком длинный.",
    common: "Этот пароль есть в списке частых — подбирают его первым. Возьми другой.",
    repetitive: "В пароле почти одни повторы. Возьми другой.",
    mismatch: "Пароли не совпадают.",
    no_memory: "Браузеру не хватило памяти для защиты пароля (нужно 256 МБ). Открой страницу на компьютере.",
    wrong_password: "Текущий пароль не подошёл.",
    weak_params: "Сервер прислал слишком слабые параметры — вход остановлен. Сообщи администратору.",
    not_understood: "Отметь, что понимаешь: без пароля ключи не восстановить.",
    network: "Сервер не ответил. Проверь соединение (VPN) и попробуй ещё раз.",
    failed: "Не получилось. Обнови страницу и попробуй ещё раз.",
  };

  const hex = (bytes) => Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  const unhex = (text) => Uint8Array.from(text.match(/../g) || [], (pair) => parseInt(pair, 16));
  const csrf = () => {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.content : "";
  };

  function status(form, text, isError) {
    const node = form.querySelector(".status");
    node.textContent = text;
    node.classList.toggle("error", Boolean(isError));
  }

  // Lets the browser paint the status line before Argon2id blocks the page for a few seconds.
  const nextFrame = () => new Promise((resolve) => setTimeout(resolve, 30));

  async function post(url, body) {
    let response;
    try {
      response = await fetch(url, {
        method: "POST",
        credentials: "same-origin",
        headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
        body: JSON.stringify(body),
      });
    } catch (_) {
      throw new Error(MESSAGES.network);
    }
    let data = {};
    try {
      data = await response.json();
    } catch (_) {
      data = {};
    }
    if (!response.ok) throw new Error(data.error || MESSAGES.failed);
    return data;
  }

  async function getJson(url) {
    const response = await fetch(url, { credentials: "same-origin", headers: { Accept: "application/json" } });
    if (!response.ok) throw new Error(MESSAGES.failed);
    return response.json();
  }

  let commonPasswords = null;
  async function common() {
    if (commonPasswords === null) {
      const response = await fetch("/static/vendor/seclists/common-passwords.txt");
      if (!response.ok) throw new Error(MESSAGES.failed);
      commonPasswords = new Set((await response.text()).split("\n"));
    }
    return commonPasswords;
  }

  function vaultMessage(error) {
    if (error instanceof window.vanityVault.VaultError) return MESSAGES[error.code] || MESSAGES.failed;
    return error.message || MESSAGES.failed;
  }

  async function newPasswordProblem(form) {
    const password = form.elements.password.value;
    if (password !== form.elements.password2.value) return MESSAGES.mismatch;
    const problem = window.vanityVault.passwordProblem(password, await common());
    return problem ? MESSAGES[problem] : null;
  }

  function guard(form, handler) {
    form.addEventListener("submit", async (event) => {
      event.preventDefault();
      const button = form.querySelector("button[type=submit]");
      button.disabled = true;
      try {
        await handler(form);
      } catch (error) {
        status(form, vaultMessage(error), true);
      } finally {
        button.disabled = false;
      }
    });
  }

  async function sodiumReady() {
    await window.sodium.ready;
    return window.sodium;
  }

  function keyFields(material) {
    return {
      auth_key: hex(material.authKey),
      public_key: hex(material.publicKey),
      salt: hex(material.salt),
      opslimit: material.opslimit,
      memlimit: material.memlimit,
      wrapped: hex(material.wrapped),
    };
  }

  const login = document.getElementById("login-form");
  if (login) {
    guard(login, async (form) => {
      const sodium = await sodiumReady();
      const name = form.elements.login.value.trim();
      status(form, "Проверяю…");
      const params = await post("/login/params", { login: name });
      status(form, "Считаю ключ из пароля (несколько секунд)…");
      await nextFrame();
      const keys = window.vanityVault.deriveKeys(
        sodium, form.elements.password.value, unhex(params.salt), params.opslimit, params.memlimit);
      sodium.memzero(keys.wrapKey);
      const answer = await post("/login", {
        login: name, auth_key: hex(keys.authKey), totp: form.elements.totp.value.trim(),
      });
      form.reset();
      window.location.assign(answer.next);
    });
  }

  const first = document.getElementById("first-form");
  if (first) {
    guard(first, async (form) => {
      if (!form.elements.understood.checked) throw new Error(MESSAGES.not_understood);
      const problem = await newPasswordProblem(form);
      if (problem) throw new Error(problem);
      const sodium = await sodiumReady();
      status(form, "Создаю ключ аккаунта (несколько секунд)…");
      await nextFrame();
      const name = form.elements.login.value.trim();
      const material = window.vanityVault.newAccountKey(
        sodium, name, form.elements.password.value,
        Number(form.dataset.opslimit), Number(form.dataset.memlimit));
      const answer = await post("/first", {
        login: name, code: form.elements.code.value.trim(), key: keyFields(material),
      });
      form.reset();
      window.location.assign(answer.next);
    });
  }

  const totp = document.getElementById("totp-form");
  if (totp) {
    guard(totp, async (form) => {
      const answer = await post("/enroll/totp", { totp: form.elements.totp.value.trim() });
      window.location.assign(answer.next);
    });
  }

  const password = document.getElementById("password-form");
  if (password) {
    guard(password, async (form) => {
      const problem = await newPasswordProblem(form);
      if (problem) throw new Error(problem);
      const sodium = await sodiumReady();
      const current = await getJson("/account/key");
      status(form, "Перешифровываю ключ (несколько секунд)…");
      await nextFrame();
      const account = {
        salt: unhex(current.salt),
        opslimit: current.opslimit,
        memlimit: current.memlimit,
        publicKey: unhex(current.public_key),
        wrapped: unhex(current.wrapped),
      };
      const changed = window.vanityVault.rewrap(
        sodium, current.login, account, form.elements.old.value, form.elements.password.value);
      const answer = await post("/account/password", {
        old_auth_key: hex(changed.oldAuthKey),
        key: keyFields({ ...changed, publicKey: account.publicKey,
          opslimit: account.opslimit, memlimit: account.memlimit }),
      });
      form.reset();
      window.location.assign(answer.next);
    });
  }
})();
