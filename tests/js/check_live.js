// Feeds static/live.js eight hours of events (one every 2 s, a job in 4 threads and the
// overview) through a minimal fake DOM and EventSource, and checks that nothing accumulates:
// DOM size and heap stay flat, and each event costs well under a frame.
//   node --expose-gc check_live.js /static
"use strict";

const assert = require("node:assert/strict");
const path = require("node:path");

const live = require(path.join(process.argv[2], "live.js"));

class FakeContext {
  constructor() { this.calls = 0; }
  measureText() { return { width: 30 }; }
}
for (const name of ["clearRect", "beginPath", "moveTo", "lineTo", "stroke", "fill", "arc", "fillText"]) {
  FakeContext.prototype[name] = function () { this.calls += 1; };
}

class FakeNode {
  constructor(tag, doc) {
    this.tagName = tag;
    this.ownerDocument = doc;
    this.children = [];
    this.parent = null;
    this.dataset = {};
    this.attributes = {};
    this.listeners = {};
    this.textContent = "";
    this.className = "";
    this.context = tag === "canvas" ? new FakeContext() : null;
  }
  get childElementCount() { return this.children.length; }
  append(...nodes) { for (const node of nodes) { node.parent = this; this.children.push(node); } }
  replaceChildren(...nodes) { this.children = []; this.append(...nodes); }
  remove() { this.parent.children = this.parent.children.filter((node) => node !== this); }
  setAttribute(name, value) { this.attributes[name] = String(value); }
  addEventListener(name, handler) { this.listeners[name] = handler; }
  getContext() { return this.context; }
  getBoundingClientRect() { return { left: 0, width: 640 }; }
}

function makeDocument(ids, data) {
  const doc = { nodes: {} };
  doc.createElement = (tag) => new FakeNode(tag, doc);
  doc.getElementById = (id) => doc.nodes[id] || null;
  for (const id of ids) doc.nodes[id] = new FakeNode("div", doc);
  Object.assign(doc.nodes[ids[0]].dataset, data);
  return doc;
}

function size(node) {
  return 1 + node.children.reduce((total, child) => total + size(child), 0);
}

class FakeEventSource {
  constructor(url) { this.url = url; this.handlers = {}; this.readyState = 1; FakeEventSource.last = this; }
  addEventListener(name, handler) { this.handlers[name] = handler; }
  close() { this.readyState = FakeEventSource.CLOSED; }
  emit(name, data) { this.handlers[name]({ data: JSON.stringify(data) }); }
}
FakeEventSource.CLOSED = 2;

const EVENTS = 8 * 3600 / 2;
const heap = () => { global.gc(); return process.memoryUsage().heapUsed; };

function jobEvent(step) {
  const keys = step * 2 * 3.1e6;
  return {
    id: 7, label: "проба", format: "tor", state: "running", found: Math.min(3, Math.floor(step / 5000)),
    wanted: 3, threads: 4, keys_tested: keys, run: `≈ ${Math.round(step * 2 / 60)} мин`,
    keys_per_second: 3.1e6 + (step % 7) * 1e4, chance: 1 - Math.exp(-keys / 1e11),
    wait_half: "≈ 3 ч", wait_ninety: "≈ 9 ч",
    best: { matched: 3 + Math.floor(step / 4000), total: 8, address: "vanity" + "a".repeat(50) },
    findings: Array.from({ length: Math.min(3, Math.floor(step / 5000)) }, (_, i) => ({
      id: i + 1, address: `vanity${i}` + "b".repeat(49), at: "2026-12-17T00:00:00+00:00",
    })),
    error: null,
  };
}

function overviewEvent(step) {
  const slot = Math.floor(step / 15);
  return {
    load: { cpu_percent: 395 - (step % 5), threads: 4, max_threads: 4 },
    running: [{ id: 7, label: "проба", format: "tor", threads: 4, cpu_percent: 395, keys_per_second: 3.1e6 }],
    others_running: { jobs: step % 2, threads: 0 },
    queued: [{ id: 8, label: "следующая", format: "sol", position: 2 }],
    others_queued: step % 3,
    speed: { tor: 3.1e6 + (step % 11) * 1e3 },
    chart: {
      end: 1797415230 + slot * 30, slot_seconds: 30,
      series: { tor: Array.from({ length: 120 }, (_, i) => 3e6 + ((slot + i) % 13) * 1e4) },
    },
  };
}

function check(name, ids, data, url, eventName, makeEvent) {
  const doc = makeDocument(ids, data);
  live.start(doc, FakeEventSource, 2);
  const source = FakeEventSource.last;
  assert.equal(source.url, url);
  let worst = 0;
  let sizes = [];
  let heapAtHour = 0;
  const started = process.hrtime.bigint();
  for (let step = 0; step < EVENTS; step += 1) {
    const before = process.hrtime.bigint();
    source.emit(eventName, makeEvent(step));
    worst = Math.max(worst, Number(process.hrtime.bigint() - before) / 1e6);
    if (step === 1800) heapAtHour = heap();
    if (step % 1800 === 0) sizes.push(Object.values(doc.nodes).reduce((t, n) => t + size(n), 0));
  }
  const total = Number(process.hrtime.bigint() - started) / 1e6;
  const growth = heap() - heapAtHour;
  console.log(`  ${name}: ${EVENTS} events, ${(total / EVENTS).toFixed(3)} ms each, worst ${worst.toFixed(1)} ms, `
    + `DOM ${sizes[0]}→${sizes[sizes.length - 1]} nodes, heap +${(growth / 1024).toFixed(0)} KiB after hour 1`);
  assert.ok(total / EVENTS < 2, "an event costs under 2 ms on average");
  assert.ok(Math.max(...sizes) <= sizes[1] + 5, "the DOM does not grow");
  assert.ok(growth < 4 * 1024 * 1024, "the heap does not grow");
  source.emit("end", {});
  assert.equal(source.readyState, FakeEventSource.CLOSED);
  assert.match(doc.nodes["live-status"].textContent, /остановлено/);
  return doc;
}

const job = check("job page",
  ["live-job", "live-status", "job-state", "job-keys", "job-speed", "job-run", "job-chance", "job-wait-half",
    "job-wait-ninety", "job-found", "job-best", "job-best-address", "job-findings"],
  { job: "7" }, "/jobs/7/events", "job", jobEvent);
assert.equal(job.nodes["job-findings"].children.length, 2);
assert.equal(job.nodes["job-best"].textContent, "совпало 6 из 8");
assert.equal(job.nodes["job-chance"].textContent, "59 %");  // 1 − e^(−0.893)

const overview = check("overview",
  ["live-overview", "live-status", "load", "running", "running-empty", "queue", "queue-note", "speeds",
    "speeds-empty", "charts"],
  {}, "/overview/events", "overview", overviewEvent);
const figures = overview.nodes.charts.children;
assert.equal(figures.length, 1, "one chart per network, reused");
const canvas = figures[0].children[1];
const before = canvas.context.calls;
live.renderOverview({ ...Object.fromEntries(Object.entries(overview.nodes).map(([k, v]) => [k, v])),
  runningEmpty: overview.nodes["running-empty"], queueNote: overview.nodes["queue-note"],
  speedsEmpty: overview.nodes["speeds-empty"] }, overviewEvent(1), 2);
assert.ok(canvas.context.calls - before < 200, "one chart draw is a bounded number of canvas calls");
// Hover readout.
canvas.listeners.mousemove({ clientX: 640 });
assert.match(figures[0].children[2].textContent, /— 3 млн ключей\/с$/);

assert.equal(live.percent(0), "0 %");
assert.equal(live.percent(0.0004), "< 0,1 %");
assert.equal(live.percent(0.5), "50 %");
assert.equal(live.speed(71000), "71 тыс. ключей/с");
console.log("live.js: ok");
