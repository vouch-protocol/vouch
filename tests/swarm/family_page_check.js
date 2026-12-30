#!/usr/bin/env node
// Headless check of the family view page over the Chrome DevTools Protocol.
// tests/swarm/test_family_page.py runs it against a real vitals service.
//
//   node cdp_check.js <url> <screenshot.png> [waitForNodes=1] [timeoutMs=30000]
//
// Env (all optional):
//   FV_DARK=1          emulate prefers-color-scheme: dark
//   FV_W, FV_H         viewport (default 1920x1080), FV_DPR (default 1)
//   FV_FPS_MS=3000     after the wait, sample requestAnimationFrame for this long
//   FV_HOVER=1         hover the first node found before the screenshot (shows the tooltip)
//   FV_HOVER_AT=x,y    with FV_HOVER=1, try this page point first
//   FV_SETTLE_MS=900   wait after the node count is reached, before the screenshot
//   FV_EXPECT_GATE=1   expect the "open from the link" panel instead of nodes
//   FV_IGNORE_NETWORK=1  do not count failed HTTP loads (a 401/403 the test expects)
//   CHROME             path to chrome-headless-shell
//   FV_WS              path to a "ws" WebSocket package (Node 18 has none built in)
//
// Prints one JSON line {ok, nodes, events, errors, ...}; exits 1 on any console
// error, page exception, page-reported error, or timeout.
"use strict";
const { spawn } = require("child_process");
const fs = require("fs");
const http = require("http");
const path = require("path");
const os = require("os");

const WS_PATH =
  process.env.FV_WS || path.join(__dirname, "..", "..", "website", "node_modules", "next", "dist", "compiled", "ws");
const WebSocket = require(WS_PATH);

const [url, shot, waitArg, timeoutArg] = process.argv.slice(2);
if (!url || !shot) {
  console.error("usage: node cdp_check.js <url> <screenshot.png> [waitForNodes] [timeoutMs]");
  process.exit(2);
}
const waitForNodes = Number(waitArg || 1);
const timeoutMs = Number(timeoutArg || 30000);
const width = Number(process.env.FV_W || 1920), height = Number(process.env.FV_H || 1080);
const dpr = Number(process.env.FV_DPR || 1);
const settleMs = Number(process.env.FV_SETTLE_MS || 900);

function findChrome() {
  if (process.env.CHROME) return process.env.CHROME;
  const base = path.join(os.homedir(), ".cache", "ms-playwright");
  const dirs = fs.readdirSync(base).filter((d) => d.startsWith("chromium_headless_shell-")).sort().reverse();
  for (const d of dirs) {
    const p = path.join(base, d, "chrome-headless-shell-linux64", "chrome-headless-shell");
    if (fs.existsSync(p)) return p;
  }
  throw new Error("chrome-headless-shell not found under " + base);
}

function getJSON(u) {
  return new Promise((res, rej) => {
    http.get(u, (r) => { let b = ""; r.on("data", (c) => (b += c)); r.on("end", () => { try { res(JSON.parse(b)); } catch (e) { rej(e); } }); }).on("error", rej);
  });
}

async function main() {
  const userDir = fs.mkdtempSync(path.join(os.tmpdir(), "fv-chrome-"));
  const chrome = spawn(findChrome(), [
    "--headless", "--no-sandbox", "--disable-gpu", "--remote-debugging-port=0",
    "--window-size=" + width + "," + height, "--user-data-dir=" + userDir,
    "--no-first-run", "--hide-scrollbars", "about:blank",
  ], { stdio: ["ignore", "ignore", "pipe"] });
  const result = { ok: false, nodes: 0, events: 0, errors: [], url: url.replace(/#.*/, "#..."), screenshot: shot };
  let finished = false;
  const done = (code) => {
    if (finished) return; finished = true;
    console.log(JSON.stringify(result));
    try { chrome.kill("SIGKILL"); } catch (e) {}
    try { fs.rmSync(userDir, { recursive: true, force: true }); } catch (e) {}
    process.exit(code);
  };
  const hardTimer = setTimeout(() => { result.errors.push("timeout after " + timeoutMs + " ms"); done(1); }, timeoutMs + 15000);

  const port = await new Promise((res, rej) => {
    let err = "";
    chrome.stderr.on("data", (c) => {
      err += c;
      const m = err.match(/DevTools listening on ws:\/\/[^:]+:(\d+)\//);
      if (m) res(Number(m[1]));
    });
    chrome.on("exit", (c) => rej(new Error("chrome exited " + c + ": " + err.slice(-500))));
  });
  const targets = await getJSON("http://127.0.0.1:" + port + "/json/list");
  const page = targets.find((t) => t.type === "page");
  const ws = new WebSocket(page.webSocketDebuggerUrl, { perMessageDeflate: false });
  await new Promise((r) => ws.on("open", r));
  let id = 0; const pending = new Map();
  const send = (method, params = {}) => new Promise((res, rej) => {
    const i = ++id; pending.set(i, { res, rej });
    ws.send(JSON.stringify({ id: i, method, params }));
  });
  ws.on("message", (raw) => {
    const msg = JSON.parse(raw);
    if (msg.id && pending.has(msg.id)) {
      const p = pending.get(msg.id); pending.delete(msg.id);
      if (msg.error) p.rej(new Error(msg.error.message)); else p.res(msg.result);
      return;
    }
    if (msg.method === "Runtime.consoleAPICalled" && (msg.params.type === "error" || msg.params.type === "assert")) {
      result.errors.push("console: " + msg.params.args.map((a) => a.value || a.description || "").join(" "));
    } else if (msg.method === "Runtime.exceptionThrown") {
      const d = msg.params.exceptionDetails;
      result.errors.push("exception: " + ((d.exception && d.exception.description) || d.text));
    } else if (msg.method === "Log.entryAdded" && msg.params.entry.level === "error" && !(process.env.FV_IGNORE_NETWORK === "1" && msg.params.entry.source === "network")) {
      result.errors.push("log(" + msg.params.entry.source + "): " + msg.params.entry.text);
    }
  });

  await send("Runtime.enable"); await send("Log.enable"); await send("Page.enable");
  await send("Emulation.setDeviceMetricsOverride", { width, height, deviceScaleFactor: dpr, mobile: false });
  if (process.env.FV_DARK === "1") {
    await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: "dark" }] });
  }
  await send("Page.navigate", { url });
  const evalv = async (expr, awaitPromise) => {
    const r = await send("Runtime.evaluate", { expression: expr, returnByValue: true, awaitPromise: !!awaitPromise });
    return r.result && r.result.value;
  };

  const t0 = Date.now();
  let state = null;
  const expectGate = process.env.FV_EXPECT_GATE === "1";
  for (;;) {
    state = await evalv("(function(){var f=window.__familyView;var g=document.getElementById('gate');return f?{ready:f.ready,nodes:f.nodes,events:f.events,errors:f.errors.slice(),gate:g&&!g.hidden?document.getElementById('gate-text').textContent:null,href:location.href}:null})()");
    if (state && expectGate && state.gate) break;
    if (state && !expectGate && state.ready && state.nodes >= waitForNodes) break;
    if (Date.now() - t0 > timeoutMs) {
      result.errors.push("timeout: waiting for " + (expectGate ? "gate" : waitForNodes + " nodes") + ", have " + JSON.stringify(state && { ready: state.ready, nodes: state.nodes, gate: state.gate }));
      break;
    }
    await new Promise((r) => setTimeout(r, 200));
  }
  await new Promise((r) => setTimeout(r, settleMs));

  if (process.env.FV_FPS_MS) {
    const ms = Number(process.env.FV_FPS_MS);
    result.fps = await evalv("new Promise(function(res){var ts=[];var end=performance.now()+" + ms + ";function f(t){ts.push(t);if(t<end)requestAnimationFrame(f);else{var d=[];for(var i=1;i<ts.length;i++)d.push(ts[i]-ts[i-1]);d.sort(function(a,b){return a-b});var s=d.reduce(function(a,b){return a+b},0);res({frames:d.length,meanMs:+(s/d.length).toFixed(2),p95Ms:+d[Math.floor(d.length*0.95)].toFixed(2),maxMs:+d[d.length-1].toFixed(2),over33:d.filter(function(x){return x>33}).length})}}requestAnimationFrame(f)})", true);
  }
  if (process.env.FV_HOVER === "1") {
    const pt = await evalv("(function(){var c=document.getElementById('canvas').getBoundingClientRect();return {x:c.left,y:c.top,w:c.width,h:c.height}})()");
    // sweep the stage until a tooltip shows
    let shown = false;
    if (process.env.FV_HOVER_AT) {
      const [hx, hy] = process.env.FV_HOVER_AT.split(",").map(Number);
      await send("Input.dispatchMouseEvent", { type: "mouseMoved", x: hx, y: hy });
      shown = await evalv("!document.getElementById('tip').hidden");
    }
    for (let y = pt.y + 160; y < pt.y + pt.h && !shown; y += 12) {
      for (let x = pt.x + 20; x < pt.x + pt.w && !shown; x += 12) {
        await send("Input.dispatchMouseEvent", { type: "mouseMoved", x, y });
        shown = await evalv("!document.getElementById('tip').hidden");
      }
    }
    result.hovered = shown;
    await new Promise((r) => setTimeout(r, 300));
  }
  const final = await evalv("(function(){var f=window.__familyView;return {ready:f.ready,nodes:f.nodes,events:f.events,checked:f.checked,unconfirmed:f.unconfirmed,errors:f.errors.slice(),href:location.href,summary:document.getElementById('summary').textContent,vh:innerHeight,vw:innerWidth}})()");
  if (final) {
    result.nodes = final.nodes; result.events = final.events; result.checked = final.checked; result.unconfirmed = final.unconfirmed; result.summary = final.summary; result.viewport = [final.vw, final.vh];
    final.errors.forEach((e) => result.errors.push("page: " + e));
    if (/#|code=/.test(final.href)) result.errors.push("the one-time code is still in the address bar");
  }
  if (state && state.gate) result.gate = state.gate;
  const png = await send("Page.captureScreenshot", { format: "png" });
  fs.writeFileSync(shot, Buffer.from(png.data, "base64"));
  result.ok = result.errors.length === 0;
  clearTimeout(hardTimer);
  ws.close();
  done(result.ok ? 0 : 1);
}

main().catch((e) => { console.log(JSON.stringify({ ok: false, errors: [String(e && e.stack || e)] })); process.exit(1); });
