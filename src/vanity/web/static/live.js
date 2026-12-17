// Live views of one job and of the miner: server-sent events. Text from the server goes in with
// textContent only. Memory is bounded by construction: every event replaces what it shows (the
// hour chart arrives whole, 120 points per network), nothing accumulates, DOM nodes are reused.
"use strict";

(function (root, factory) {
  const live = factory();
  if (typeof module === "object" && module.exports) module.exports = live;
  else live.start(root.document, root.EventSource, root.devicePixelRatio || 1);
})(typeof window !== "undefined" ? window : globalThis, function () {
  const STATES = {
    queued: "в очереди", running: "идёт", paused: "на паузе", done: "готово",
    cancelled: "отменена", expired: "истёк предел", failed: "ошибка",
  };
  const NETWORKS = { btc: "Bitcoin", eth: "Ethereum", tron: "TRON", sol: "Solana", tor: "Tor", xmr: "Monero" };
  const ACCENT = "#7cc4ff";
  const MUTED = "#9aa3ad";
  const GRID = "#262c35";

  function count(value) {
    return Math.round(value).toLocaleString("ru-RU");
  }

  function speed(value) {
    if (value === null || value === undefined) return "—";
    const steps = [[1e9, "млрд"], [1e6, "млн"], [1e3, "тыс."]];
    for (const [size, name] of steps) {
      if (value >= size) {
        return `${(value / size).toLocaleString("ru-RU", { maximumFractionDigits: 1 })} ${name} ключей/с`;
      }
    }
    return `${count(value)} ключей/с`;
  }

  function percent(chance) {
    if (chance <= 0) return "0 %";
    if (chance < 0.001) return "< 0,1 %";
    if (chance > 0.999 && chance < 1) return "> 99,9 %";
    return `${(chance * 100).toLocaleString("ru-RU", { maximumFractionDigits: 1 })} %`;
  }

  function set(node, text) {
    if (node && node.textContent !== text) node.textContent = text;
  }

  // ---- one job

  function renderJob(view, job) {
    set(view.state, STATES[job.state] + (job.error ? ` (${job.error})` : ""));
    set(view.keys, count(job.keys_tested));
    set(view.speed, job.state === "running" ? speed(job.keys_per_second) : "не идёт");
    set(view.run, job.run);
    set(view.chance, percent(job.chance));
    set(view.waitHalf, job.wait_half === null ? "— (задача не идёт)" : job.wait_half);
    set(view.waitNinety, job.wait_ninety === null ? "— (задача не идёт)" : job.wait_ninety);
    set(view.found, `${job.found} из ${job.wanted}`);
    if (job.best) {
      set(view.best, `совпало ${job.best.matched} из ${job.best.total}`);
      set(view.bestAddress, job.best.address);
    } else {
      set(view.best, "пока нет");
      set(view.bestAddress, "");
    }
    // Findings only grow (at most 100); rebuild the list only when the count changes.
    if (view.findings.childElementCount !== job.findings.length) {
      const doc = view.findings.ownerDocument;
      view.findings.replaceChildren(...job.findings.map((finding) => {
        const item = doc.createElement("li");
        item.textContent = finding.address;
        item.className = "address";
        return item;
      }));
    }
  }

  // ---- the miner overview

  function row(doc, cells) {
    const tr = doc.createElement("tr");
    for (const text of cells) {
      const td = doc.createElement("td");
      td.textContent = text;
      tr.append(td);
    }
    return tr;
  }

  function cpu(value) {
    return value === null || value === undefined ? "—" : `${Math.round(value)} %`;
  }

  function renderOverview(view, data, ratio) {
    const load = data.load;
    set(view.load, `${cpu(load.cpu_percent)} процессора (100 % — одно ядро), потоков ${load.threads} из ${load.max_threads}`);
    const doc = view.running.ownerDocument;
    view.running.replaceChildren(...data.running.map((job) => row(doc, [
      `№${job.id} ${job.label}`, job.format, String(job.threads), cpu(job.cpu_percent), speed(job.keys_per_second),
    ])));
    const others = data.others_running;
    set(view.runningEmpty, others.jobs ? `и чужих задач: ${others.jobs}, потоков у них ${others.threads}` :
      (data.running.length ? "" : "Моих задач сейчас не подбирается."));
    view.queue.replaceChildren(...data.queued.map((job) => row(doc, [
      `№${job.id} ${job.label}`, job.format, String(job.position),
    ])));
    set(view.queueNote, data.others_queued ? `и чужих задач в очереди: ${data.others_queued}` :
      (data.queued.length ? "" : "Очередь пуста."));
    const speeds = Object.entries(data.speed);
    view.speeds.replaceChildren(...speeds.map(([network, value]) => row(doc, [NETWORKS[network] || network, speed(value)])));
    set(view.speedsEmpty, speeds.length ? "" : "Моих работающих задач нет.");
    renderCharts(view.charts, data.chart, ratio);
  }

  // One small chart per network: their speeds differ by orders of magnitude, so each gets its
  // own scale (never two scales on one chart). Nodes are kept per network and reused.
  function renderCharts(container, chart, ratio) {
    const doc = container.ownerDocument;
    const networks = Object.keys(chart.series);
    for (const figure of Array.from(container.children)) {
      if (!networks.includes(figure.dataset.network)) figure.remove();
    }
    for (const network of networks) {
      let figure = Array.from(container.children).find((node) => node.dataset.network === network);
      if (!figure) {
        figure = doc.createElement("figure");
        figure.dataset.network = network;
        figure.className = "chart";
        const caption = doc.createElement("figcaption");
        caption.textContent = NETWORKS[network] || network;
        const canvas = doc.createElement("canvas");
        canvas.width = 640 * ratio;
        canvas.height = 140 * ratio;
        canvas.setAttribute("role", "img");
        const readout = doc.createElement("p");
        readout.className = "hint readout";
        figure.append(caption, canvas, readout);
        container.append(figure);
        canvas.addEventListener("mousemove", (event) => hover(figure, event));
        canvas.addEventListener("mouseleave", () => hover(figure, null));
      }
      const points = chart.series[network];
      // The overview changes every few seconds, the chart every 30 s: redraw only then.
      const key = `${chart.end}:${points.join(",")}`;
      if (figure.drawn === key) continue;
      figure.drawn = key;
      figure.chart = { points, end: chart.end, slot: chart.slot_seconds };
      const canvas = figure.children[1];
      canvas.setAttribute("aria-label",
        `${NETWORKS[network] || network}: скорость за час, сейчас ${speed(points[points.length - 1])}`);
      draw(canvas, points, ratio, null);
      hover(figure, null);
    }
  }

  function slotTime(chart, index) {
    const at = new Date((chart.end - (chart.points.length - index) * chart.slot) * 1000);
    return at.toLocaleTimeString("ru-RU", { hour: "2-digit", minute: "2-digit", second: "2-digit" });
  }

  function hover(figure, event) {
    const chart = figure.chart;
    const canvas = figure.children[1];
    const readout = figure.children[2];
    const ratio = canvas.width / 640;
    if (!event) {
      const last = chart.points[chart.points.length - 1];
      set(readout, `сейчас ${speed(last)}, максимум за час ${speed(Math.max(...chart.points))}`);
      return;
    }
    const box = canvas.getBoundingClientRect();
    const share = (event.clientX - box.left) / box.width;
    const index = Math.max(0, Math.min(chart.points.length - 1, Math.round(share * (chart.points.length - 1))));
    draw(canvas, chart.points, ratio, index);
    set(readout, `${slotTime(chart, index)} — ${speed(chart.points[index])}`);
  }

  function draw(canvas, points, ratio, marked) {
    const context = canvas.getContext("2d");
    const width = canvas.width;
    const height = canvas.height;
    const pad = { left: 4 * ratio, right: 4 * ratio, top: 18 * ratio, bottom: 18 * ratio };
    const top = Math.max(...points, 1) * 1.1;
    const x = (index) => pad.left + (index / (points.length - 1)) * (width - pad.left - pad.right);
    const y = (value) => height - pad.bottom - (value / top) * (height - pad.top - pad.bottom);
    context.clearRect(0, 0, width, height);
    context.lineWidth = ratio;
    context.strokeStyle = GRID;
    context.beginPath();
    context.moveTo(pad.left, y(0));
    context.lineTo(width - pad.right, y(0));
    context.stroke();
    context.fillStyle = MUTED;
    context.font = `${11 * ratio}px system-ui, sans-serif`;
    context.textBaseline = "top";
    context.fillText(`до ${speed(top / 1.1)}`, pad.left, 2 * ratio);
    context.textBaseline = "bottom";
    context.fillText("−60 мин", pad.left, height);
    const now = "сейчас";
    context.fillText(now, width - pad.right - context.measureText(now).width, height);
    context.strokeStyle = ACCENT;
    context.lineWidth = 2 * ratio;
    context.lineJoin = "round";
    context.beginPath();
    points.forEach((value, index) => (index ? context.lineTo(x(index), y(value)) : context.moveTo(x(index), y(value))));
    context.stroke();
    if (marked !== null) {
      context.strokeStyle = MUTED;
      context.lineWidth = ratio;
      context.beginPath();
      context.moveTo(x(marked), pad.top);
      context.lineTo(x(marked), y(0));
      context.stroke();
      context.fillStyle = ACCENT;
      context.beginPath();
      context.arc(x(marked), y(points[marked]), 4 * ratio, 0, 2 * Math.PI);
      context.fill();
    }
  }

  // ---- wiring

  function connect(doc, EventSourceClass, url, name, render) {
    const status = doc.getElementById("live-status");
    const source = new EventSourceClass(url);
    source.addEventListener(name, (event) => {
      render(JSON.parse(event.data));
      set(status, "обновляется само");
    });
    source.addEventListener("end", () => {
      source.close();
      set(status, "Обновление остановлено: сессия закончилась или задачи больше нет. Обнови страницу.");
    });
    source.addEventListener("error", () => {
      // EventSource reconnects by itself after a dropped stream; after a refusal it is closed.
      set(status, source.readyState === EventSourceClass.CLOSED
        ? "Обновление остановлено (выход из аккаунта или слишком много открытых вкладок). Обнови страницу."
        : "связь прервалась, переподключаюсь…");
    });
    return source;
  }

  function start(doc, EventSourceClass, ratio) {
    const byId = (id) => doc.getElementById(id);
    const jobRoot = byId("live-job");
    if (jobRoot) {
      const view = {
        state: byId("job-state"), keys: byId("job-keys"), speed: byId("job-speed"), run: byId("job-run"),
        chance: byId("job-chance"), waitHalf: byId("job-wait-half"), waitNinety: byId("job-wait-ninety"),
        found: byId("job-found"), best: byId("job-best"), bestAddress: byId("job-best-address"),
        findings: byId("job-findings"),
      };
      connect(doc, EventSourceClass, `/jobs/${jobRoot.dataset.job}/events`, "job", (job) => renderJob(view, job));
    }
    if (byId("live-overview")) {
      const view = {
        load: byId("load"), running: byId("running"), runningEmpty: byId("running-empty"),
        queue: byId("queue"), queueNote: byId("queue-note"), speeds: byId("speeds"),
        speedsEmpty: byId("speeds-empty"), charts: byId("charts"),
      };
      connect(doc, EventSourceClass, "/overview/events", "overview", (data) => renderOverview(view, data, ratio));
    }
  }

  return { renderJob, renderOverview, speed, percent, count, start };
});
