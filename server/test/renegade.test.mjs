import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { createHmac, randomBytes } from "node:crypto";
import { on, once } from "node:events";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import http from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { after, before, test } from "node:test";
import { setTimeout as delay } from "node:timers/promises";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { StreamableHTTPClientTransport } from "@modelcontextprotocol/sdk/client/streamableHttp.js";
import WebSocket from "ws";

const key = "renegade-test-key-0123456789";
const bearer = { Authorization: "Bearer " + key };
const chromeOrigin = "chrome-extension://abcdefghijklmnopabcdefghijklmnop";
const sign = (secret, text) => createHmac("sha256", secret).update(text).digest("base64url");
const linkPattern = /\/#(?:[A-HJ-NP-Z2-9]{4}-){2}[A-HJ-NP-Z2-9]{4}/;
let proc, exited, dataDir, base, log = "";

before(async () => {
  const probe = http.createServer();
  await new Promise((resolve) => probe.listen(0, "127.0.0.1", resolve));
  const { port } = probe.address();
  await new Promise((resolve) => probe.close(resolve));
  base = "http://127.0.0.1:" + port;
  dataDir = await mkdtemp(join(tmpdir(), "cr-renegade-test-"));
  const env = { ...process.env, PORT: String(port), PUBLIC_URL: base, DATA_DIR: dataDir, MCP_API_KEY: key, REA: "0" };
  delete env.ALLOW_NO_AUTH;
  proc = spawn(process.execPath, ["src/index.js"], { cwd: new URL("../", import.meta.url), env });
  exited = once(proc, "exit");
  for (const stream of [proc.stdout, proc.stderr]) stream.on("data", (chunk) => { log += chunk; });
  for (let i = 0; i < 120; i++) {
    const health = await fetch(base + "/health").catch(() => null);
    if (health && log.includes("Browser Renegade pairing link:")) {
      await health.arrayBuffer();
      return;
    }
    if (proc.exitCode !== null) break;
    await delay(100);
  }
  assert.fail("The Code Runner process did not boot.\n" + log);
});

after(async () => {
  if (proc) {
    if (proc.exitCode === null) proc.kill("SIGTERM");
    await exited;
  }
  if (dataDir) await rm(dataDir, { recursive: true, force: true });
});

async function client(t, user) {
  const mcp = new Client({ name: "renegade-test", version: "1.0" });
  await mcp.connect(new StreamableHTTPClientTransport(new URL(base + "/mcp"), {
    requestInit: { headers: { ...bearer, "X-User-ID": user } },
  }));
  t.after(() => mcp.close());
  return mcp;
}

function openExtension(t) {
  const socket = new WebSocket(base.replace("http:", "ws:") + "/extension", { origin: chromeOrigin });
  t.after(() => socket.terminate());
  const frames = on(socket, "message");
  return {
    socket,
    send: (frame) => socket.send(JSON.stringify(frame)),
    next: async () => JSON.parse((await frames.next()).value[0].toString()),
  };
}

const request = (route, method = "GET", authenticated = true) => fetch(base + route, { method, headers: authenticated ? bearer : {} });

test("pair and device management require Code Runner authentication and the boot log contains the pairing link", async () => {
  assert.match(log, /Browser Renegade pairing link: http:\/\/127\.0\.0\.1:\d+\/#/);
  assert.equal((await request("/renegade/pair", "POST", false)).status, 401);
  assert.equal((await request("/renegade/devices", "GET", false)).status, 401);
  assert.equal((await request("/renegade/devices/d-" + "A".repeat(22), "DELETE", false)).status, 401);
  const pair = await (await request("/renegade/pair", "POST")).json();
  assert.match(pair.link, linkPattern);
  assert.ok(pair.expiresAt > Date.now());
  assert.deepEqual(Object.keys(pair).sort(), ["expiresAt", "link"]);
  assert.equal((await request("/bridge/pair", "POST")).status, 404);
});

test("upgrades for old and unrelated paths are closed", async () => {
  for (const route of ["/bridge", "/other", "/extension?unexpected=1"]) {
    const socket = new WebSocket(base.replace("http:", "ws:") + route, { origin: chromeOrigin });
    socket.on("error", () => {});
    await new Promise((resolve, reject) => {
      socket.once("close", resolve);
      socket.once("open", () => { socket.terminate(); reject(new Error("Unexpected upgrade at " + route)); });
    });
  }
});

test("pairing and device hello enable MCP browser tools, progress and per-user tab scopes", { timeout: 10_000 }, async t => {
  const first = await client(t, "first+user");
  const second = await client(t, "first-user");
  const initial = (await first.listTools()).tools;
  for (const retained of ["browser_state", "browser_tabs", "browser_run", "browser_act"]) {
    assert.ok(initial.some(({ name }) => name === retained));
  }
  const offline = await first.callTool({ name: "browser_status" });
  assert.match(offline.content[0].text, linkPattern);
  assert.match(offline.content[0].text, /Settings > Advanced > Agent access > Server with pairing link/);
  const legacyOffline = await first.callTool({ name: "browser_state" });
  assert.match(legacyOffline.content[0].text, /Settings > Advanced > Agent access > Server with pairing link/);
  const legacyLink = legacyOffline.content[0].text.match(linkPattern)?.[0];
  assert.ok(legacyLink);
  const nextLegacy = await first.callTool({ name: "browser_state" });
  const nextLegacyLink = nextLegacy.content[0].text.match(linkPattern)?.[0];
  assert.ok(nextLegacyLink);
  assert.notEqual(nextLegacyLink, legacyLink);
  const { link } = await (await request("/renegade/pair", "POST")).json();

  const pairing = openExtension(t);
  assert.equal((await pairing.next()).type, "challenge");
  const pairingClosed = once(pairing.socket, "close");
  pairing.send({ type: "pair", code: new URL(link).hash.slice(1), name: "Stand-in browser" });
  const paired = await pairing.next();
  assert.equal(paired.type, "paired");
  assert.equal((await pairingClosed)[0], 4100);
  const browser = openExtension(t);
  const challenge = await browser.next();
  const nonce = randomBytes(32).toString("base64url");
  browser.send({ type: "hello", deviceId: paired.deviceId, nonce, version: "1.2.3", proof: sign(paired.deviceToken, `ext|${challenge.nonce}|${nonce}`) });
  assert.deepEqual(await browser.next(), { type: "welcome", serverVersion: challenge.serverVersion,
    proof: sign(paired.deviceToken, `hub|${challenge.nonce}|${nonce}`) });
  const schema = { type: "object", properties: { query: { type: "string" } } };
  browser.send({ type: "tools", tools: [
    { name: "renegade_read", description: "Read a browser tab.", inputSchema: schema },
    { name: "run_code", description: "Conflicting test tool", inputSchema: schema },
    { name: "crb_request", description: "Legacy browser transport", inputSchema: schema },
    { name: "crb_fixture", description: "Another internal tool", inputSchema: schema },
  ] });
  browser.send({ type: "ping" });
  assert.deepEqual(await browser.next(), { type: "pong" });
  const tools = (await first.listTools()).tools;
  assert.equal(tools.filter(({ name }) => name === "run_code").length, 1);
  assert.match(log, /Browser Renegade tool skipped.*run_code/);
  assert.deepEqual(tools.find(({ name }) => name === "renegade_read").inputSchema, schema);

  assert.equal(tools.some(({ name }) => name.startsWith("crb_")), false);
  const internal = await first.callTool({ name: "crb_request", arguments: {} });
  assert.equal(internal.isError, true);

  const scopes = [];
  for (const mcp of [first, second, first]) {
    const progress = [];
    const args = { query: "hello" };
    const call = mcp.callTool({ name: "renegade_read", arguments: args }, undefined,
      { onprogress: ({ message }) => progress.push(message) });
    const forwarded = await browser.next();
    assert.equal(forwarded.type, "call");
    assert.equal(forwarded.name, "renegade_read");
    assert.deepEqual(forwarded.args, args);
    assert.match(forwarded.client.id, /^cr-[A-Za-z0-9_-]{43}$/);
    scopes.push(forwarded.client.id);
    browser.send({ type: "progress", id: forwarded.id, message: "Reading the tab" });
    browser.send({ type: "result", id: forwarded.id, content: [{ type: "text", text: "From the browser" }] });
    assert.equal((await call).content[0].text, "From the browser");
    assert.deepEqual(progress, ["Reading the tab"]);
  }
  assert.equal(scopes[0], scopes[2]);
  assert.notEqual(scopes[0], scopes[1]);
  const page = { tabId: 7, title: "Fixture", url: "https://example.test/" };
  async function legacyState(args, reply) {
    const call = first.callTool({ name: "browser_state", arguments: { tabId: page.tabId, ...args } });
    const forwarded = await browser.next();
    assert.equal(forwarded.type, "call");
    assert.equal(forwarded.name, "crb_request");
    assert.equal(forwarded.client.id, scopes[0]);
    assert.equal(forwarded.args.request.op, "page.state");
    assert.equal(forwarded.args.request.tabId, page.tabId);
    assert.equal(forwarded.args.request.mode, args.mode);
    browser.send({ type: "result", id: forwarded.id,
      content: [{ type: "text", text: JSON.stringify({ ok: true, ...page, ...reply }) }] });
    return call;
  }
  const snapshot = await legacyState({ mode: "elements", scope: "page", save_to: "findings.md" }, {
    scope: "page", count: 1, scroll: { above: 0, below: 200, viewport: 600 }, text: "[1]<button>Search</button>",
  });
  assert.match(snapshot.content[0].text, /^Tab #7 - Fixture\nURL: https:\/\/example.test\//);
  assert.match(snapshot.content[0].text, /\[1\]<button>Search<\/button>/);
  assert.match(snapshot.content[0].text, /saved to findings\.md in the workspace/);
  const saved = await first.callTool({ name: "serve_file", arguments: { path: "findings.md", as: "text" } });
  assert.match(saved.content[0].text, /\[1\]<button>Search<\/button>/);

  const data = (await readFile(new URL("./fixtures/small-photo.png", import.meta.url))).toString("base64");
  const screenshot = await legacyState({ mode: "screenshot", path: "capture.png" }, { format: "png", data, highlighted: 1 });
  assert.match(screenshot.content[0].text, /Screenshot of tab #7 \(Fixture\) saved as capture\.png/);
  assert.deepEqual(screenshot.content[1], { type: "image", mimeType: "image/png", data });
  const savedScreenshot = await first.callTool({ name: "serve_file", arguments: { path: "capture.png", as: "image" } });
  assert.ok(savedScreenshot.content.some((item) => item.type === "image" && item.data === data));

  const { devices } = await (await request("/renegade/devices")).json();
  assert.equal(devices[0].id, paired.deviceId);
  assert.equal(devices[0].connected, true);
  const closed = once(browser.socket, "close");
  assert.deepEqual(await (await request("/renegade/devices/" + paired.deviceId, "DELETE")).json(), { revoked: true });
  assert.equal((await closed)[0], 4403);
  const disconnected = await first.callTool({ name: "renegade_read", arguments: {} });
  assert.equal(disconnected.isError, true);
  assert.match(disconnected.content[0].text, linkPattern);
});

test("MCP users pair independently and use the shared browser only when they have no private device", { timeout: 10_000 }, async t => {
  const alice = await client(t, "alice");
  const bob = await client(t, "bob");
  const carol = await client(t, "carol");
  const star = await client(t, "*");

  const aliceStatus = JSON.parse((await alice.callTool({ name: "browser_status" })).content[0].text.split("\n", 1)[0]);
  const bobSetup = (await bob.callTool({ name: "browser_state" })).content[0].text;
  const linkA = aliceStatus.pairing.link;
  const linkB = base + bobSetup.match(linkPattern)[0];
  assert.notEqual(linkA, linkB);

  async function connect(link, nativeTool) {
    const pairing = openExtension(t);
    assert.equal((await pairing.next()).type, "challenge");
    const pairingClosed = once(pairing.socket, "close");
    pairing.send({ type: "pair", code: new URL(link).hash.slice(1), name: nativeTool });
    const device = await pairing.next();
    assert.equal(device.type, "paired");
    assert.equal((await pairingClosed)[0], 4100);
    const browser = openExtension(t);
    const challenge = await browser.next();
    const nonce = randomBytes(32).toString("base64url");
    browser.send({ type: "hello", deviceId: device.deviceId, nonce, version: "1.2.3",
      proof: sign(device.deviceToken, "ext|" + challenge.nonce + "|" + nonce) });
    assert.equal((await browser.next()).type, "welcome");
    browser.send({ type: "tools", tools: [nativeTool, "crb_request"].map(name => ({ name, inputSchema: { type: "object" } })) });
    browser.send({ type: "ping" });
    assert.equal((await browser.next()).type, "pong");
    return { ...browser, id: device.deviceId };
  }

  async function nativeCall(mcp, tool, browser) {
    const result = mcp.callTool({ name: tool });
    const call = await browser.next();
    assert.equal(call.name, tool);
    browser.send({ type: "result", id: call.id, content: [{ type: "text", text: tool }] });
    assert.equal((await result).content[0].text, tool);
  }

  const a = await connect(linkA, "alice_read");
  const b = await connect(linkB, "bob_read");
  const testTools = new Set(["alice_read", "bob_read", "star_read", "shared_read"]);
  const visible = async mcp => (await mcp.listTools()).tools.map(({ name }) => name).filter(name => testTools.has(name));
  assert.deepEqual(await visible(alice), ["alice_read"]);
  assert.deepEqual(await visible(bob), ["bob_read"]);
  assert.deepEqual(await visible(carol), []);
  const carolStatus = JSON.parse((await carol.callTool({ name: "browser_status" })).content[0].text.split("\n", 1)[0]);
  assert.equal(carolStatus.extensionConnected, false);
  assert.match(carolStatus.pairing.link, linkPattern);
  const foreign = await carol.callTool({ name: "alice_read" });
  assert.equal(foreign.isError, true);
  await nativeCall(alice, "alice_read", a);
  await nativeCall(bob, "bob_read", b);
  const legacy = bob.callTool({ name: "browser_tabs" });
  const call = await b.next();
  assert.equal(call.name, "crb_request");
  assert.equal(call.args.request.op, "tabs.list");
  b.send({ type: "result", id: call.id,
    content: [{ type: "text", text: JSON.stringify({ ok: true, tabs: [] }) }] });
  assert.match((await legacy).content[0].text, /No tabs found/);

  const scoped = await fetch(base + "/renegade/pair", { method: "POST", headers: { ...bearer, "X-User-ID": "*" } });
  assert.equal(scoped.status, 200);
  const privateStar = await connect((await scoped.json()).link, "star_read");
  assert.deepEqual(await visible(carol), []);
  await nativeCall(star, "star_read", privateStar);

  const shared = await request("/renegade/pair", "POST").then(res => res.json());
  const sharedBrowser = await connect(shared.link, "shared_read");
  await nativeCall(carol, "shared_read", sharedBrowser);
  assert.deepEqual(await visible(alice), ["alice_read"]);
  assert.deepEqual(await visible(bob), ["bob_read"]);
  assert.deepEqual(await visible(carol), ["shared_read"]);
  const devices = await request("/renegade/devices").then(res => res.json());
  const byId = new Map(devices.devices.map(device => [device.id, device]));
  assert.equal(byId.get(a.id).connected, true);
  assert.equal(byId.get(b.id).connected, true);
  assert.notEqual(byId.get(a.id).user, byId.get(b.id).user);
  assert.notEqual(byId.get(privateStar.id).user, "*");
  assert.ok(devices.devices.some(device => device.user === "*"));

  const closed = once(a.socket, "close");
  a.socket.close();
  await closed;
  const statusText = (await alice.callTool({ name: "browser_status" })).content[0].text;
  const offline = JSON.parse(statusText.split("\n", 1)[0]);
  assert.equal(offline.extensionConnected, false);
  assert.match(statusText, /Your browser is offline\. Open Chrome or pair again/);
  assert.deepEqual(await visible(alice), ["alice_read"]);
  const nativeOffline = await alice.callTool({ name: "alice_read" });
  assert.equal(nativeOffline.isError, true);
  assert.ok(nativeOffline.content[0].text.includes(offline.pairing.link));
  const legacyOffline = (await alice.callTool({ name: "browser_tabs" })).content[0].text;
  assert.match(legacyOffline, /Your browser is offline\. Open Chrome or pair again/);
  const aliceLink = await fetch(base + "/renegade/pair", { method: "POST", headers: { ...bearer, "X-User-ID": "alice" } }).then(res => res.json());
  assert.ok(legacyOffline.includes(aliceLink.link));

  assert.equal((await request("/renegade/devices/" + a.id, "DELETE")).status, 200);
  assert.deepEqual(await visible(alice), ["shared_read"]);
  await nativeCall(alice, "shared_read", sharedBrowser);
});
