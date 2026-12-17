// Search jobs: the form with a live estimate from the server, and the job list refreshed every
// few seconds. All text from the server is put in with textContent, never as HTML.
"use strict";

(function () {
  const form = document.getElementById("job-form");
  if (!form) return;
  const patterns = document.getElementById("patterns");
  const estimateBox = document.getElementById("estimate");
  const create = document.getElementById("create");
  const status = document.getElementById("form-status");
  const list = document.getElementById("jobs");
  const empty = document.getElementById("jobs-empty");
  const MAX_PATTERNS = 8;

  const KINDS = [
    ["prefix", "начинается с", ["text"]],
    ["suffix", "кончается на", ["text"]],
    ["contains", "содержит", ["text"]],
    ["prefix_suffix", "начало и конец", ["prefix", "suffix"]],
    ["repeat", "повтор символа", ["count", "character"]],
    ["digits_only", "только цифры (0x…)", []],
    ["letters_only", "только буквы (0x…)", []],
    ["regex", "регулярное выражение", ["pattern"]],
  ];
  const PLACEHOLDERS = {
    text: "текст адреса, с началом формата (1…, 0x…)",
    prefix: "начало",
    suffix: "конец",
    count: "сколько подряд",
    character: "символ (любой — пусто)",
    pattern: "regex, до 64 символов",
  };
  const STATES = {
    queued: "в очереди", running: "идёт", paused: "на паузе", done: "готово",
    cancelled: "отменена", expired: "истёк предел", failed: "ошибка",
  };

  function csrf() {
    const meta = document.querySelector('meta[name="csrf-token"]');
    return meta ? meta.content : "";
  }

  async function post(url, body) {
    const response = await fetch(url, {
      method: "POST",
      credentials: "same-origin",
      headers: { "Content-Type": "application/json", "X-CSRF-Token": csrf() },
      body: body === undefined ? undefined : JSON.stringify(body),
    });
    let data = {};
    try { data = await response.json(); } catch (error) { data = {}; }
    if (response.status === 422 && Array.isArray(data.detail)) {
      return { ok: false, error: "поля заполнены неверно" };
    }
    return data;
  }

  function element(tag, text, className) {
    const node = document.createElement(tag);
    if (text !== undefined) node.textContent = text;
    if (className) node.className = className;
    return node;
  }

  function addPattern() {
    if (patterns.children.length >= MAX_PATTERNS) return;
    const row = element("div", undefined, "pattern");
    const kind = element("select");
    for (const [value, label] of KINDS) {
      const option = element("option", label);
      option.value = value;
      kind.append(option);
    }
    const fields = element("span", undefined, "pattern");
    const remove = element("button", "убрать", "link");
    remove.type = "button";
    remove.addEventListener("click", () => {
      if (patterns.children.length > 1) { row.remove(); changed(); }
    });
    function draw() {
      fields.replaceChildren();
      const spec = KINDS.find(([value]) => value === kind.value);
      for (const name of spec[2]) {
        const input = element("input");
        input.name = name;
        input.placeholder = PLACEHOLDERS[name];
        input.autocomplete = "off";
        if (name === "count") { input.type = "number"; input.min = "2"; input.max = "64"; }
        if (name === "character") input.maxLength = 1;
        input.addEventListener("input", changed);
        fields.append(input);
      }
    }
    kind.addEventListener("change", () => { draw(); changed(); });
    draw();
    row.append(kind, fields, remove);
    patterns.append(row);
  }

  function readPattern(row) {
    const kind = row.querySelector("select").value;
    const pattern = { kind };
    for (const input of row.querySelectorAll("input")) {
      if (input.name === "count") pattern.count = Number.parseInt(input.value, 10) || 0;
      else if (input.name === "character") { if (input.value) pattern.character = input.value; }
      else pattern[input.name] = input.value.trim();
    }
    return pattern;
  }

  function readForm() {
    const data = new FormData(form);
    return {
      rule: {
        format: data.get("format"),
        case_sensitive: form.elements.case_sensitive.checked,
        patterns: Array.from(patterns.children, readPattern),
      },
      wanted: Number.parseInt(data.get("wanted"), 10) || 1,
      priority: Number.parseInt(data.get("priority"), 10),
      time_limit_hours: Number.parseInt(data.get("time_limit_hours"), 10) || 1,
      label: String(data.get("label") || ""),
    };
  }

  function showEstimate(answer) {
    estimateBox.replaceChildren();
    estimateBox.className = "estimate";
    if (!answer.ok) {
      estimateBox.classList.add("error");
      estimateBox.textContent = answer.error || "правило не подходит";
      create.disabled = true;
      return;
    }
    const lines = [
      `Медиана ${answer.median}, 90 % — ${answer.p90} (около ${Math.round(answer.attempts).toLocaleString("ru")} ключей при ${answer.keys_per_second.toLocaleString("ru")} в секунду).`,
    ];
    if (answer.slow) lines.push("bc1p… (Taproot) примерно в 100 раз медленнее остальных форматов.");
    if (answer.verdict === "warn") lines.push("Долго: больше 30 дней в 9 случаях из 10.");
    if (answer.verdict === "refuse") {
      lines.push(`Больше года — такую задачу не запустить. Уберите символов: ${answer.drop}.`);
    }
    for (const line of lines) estimateBox.append(element("p", line, "hint"));
    if (answer.verdict !== "ok") estimateBox.classList.add("warning");
    create.disabled = answer.verdict === "refuse";
  }

  let timer = 0;
  let generation = 0;
  function changed() {
    create.disabled = true;
    clearTimeout(timer);
    timer = setTimeout(async () => {
      const mine = ++generation;
      const body = readForm();
      const answer = await post("/jobs/estimate", { rule: body.rule, wanted: body.wanted });
      if (mine === generation) showEstimate(answer);
    }, 400);
  }

  form.addEventListener("input", (event) => {
    if (event.target.name !== "label") changed();
  });
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    create.disabled = true;
    status.textContent = "";
    status.className = "status";
    const answer = await post("/jobs", readForm());
    if (answer.ok) {
      status.textContent = `Задача №${answer.id} в очереди.`;
      refresh();
    } else {
      status.textContent = answer.error || "не получилось";
      status.classList.add("error");
    }
    changed();
  });
  document.getElementById("add-pattern").addEventListener("click", () => { addPattern(); changed(); });

  function describeRule(rule) {
    return rule.patterns.map((p) => {
      switch (p.kind) {
        case "prefix": return `${p.text}…`;
        case "suffix": return `…${p.text}`;
        case "contains": return `…${p.text}…`;
        case "prefix_suffix": return `${p.prefix}…${p.suffix}`;
        case "repeat": return `${p.count}× ${p.character || "любой"}`;
        case "digits_only": return "только цифры";
        case "letters_only": return "только буквы";
        case "regex": return `/${p.pattern}/`;
        default: return p.kind;
      }
    }).join(" или ") + (rule.case_sensitive ? "" : " (без регистра)");
  }

  function actionButton(job, action, label) {
    const button = element("button", label);
    button.type = "button";
    button.addEventListener("click", async () => {
      button.disabled = true;
      await post(`/jobs/${job.id}/${action}`);
      refresh();
    });
    return button;
  }

  function row(job) {
    const tr = element("tr");
    const percent = Math.min(job.progress * 100, 999).toFixed(job.progress < 0.1 ? 2 : 0);
    const cells = [
      String(job.id),
      job.label,
      `${job.format}: ${describeRule(job.rule)}`,
      STATES[job.state] + (job.error ? ` (${job.error})` : ""),
      `${job.found} из ${job.wanted}`,
      `${percent} % ожидаемого`,
      String(job.threads),
      `${job.run} из ${job.limit}`,
    ];
    const [number, ...rest] = cells;
    const link = element("a", number);
    link.href = `/jobs/${job.id}`;
    const first = element("td");
    first.append(link);
    tr.append(first);
    for (const text of rest) tr.append(element("td", text));
    const actions = element("td");
    if (job.state === "queued" || job.state === "running") {
      actions.append(actionButton(job, "pause", "пауза"));
    }
    if (job.state === "paused") actions.append(actionButton(job, "resume", "дальше"));
    if (["queued", "running", "paused"].includes(job.state)) {
      actions.append(actionButton(job, "cancel", "отменить"));
    }
    tr.append(actions);
    return tr;
  }

  async function refresh() {
    try {
      const response = await fetch("/jobs.json", { credentials: "same-origin" });
      if (!response.ok) return;
      const data = await response.json();
      list.replaceChildren(...data.jobs.map(row));
      empty.hidden = data.jobs.length > 0;
    } catch (error) {
      // The next refresh tries again.
    }
  }

  addPattern();
  changed();
  refresh();
  setInterval(refresh, 3000);
})();
