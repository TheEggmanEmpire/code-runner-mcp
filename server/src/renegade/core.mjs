// Vendored from LLM_browser/mcp-server/core.mjs.
import { randomUUID } from 'node:crypto';
import { STATUS_CODES } from 'node:http';
import { isIP } from 'node:net';
import { deriveDeviceToken, isNonce, newNonce, proof, secretMatches } from './auth.mjs';
import { createDeviceStore, isDeviceId } from './devices.mjs';
import { hasForwardingHeaders, isExtensionOrigin, isLocalHost } from './network.mjs';
import { createPairing } from './pairing.mjs';
import { isObject, listTools, normalizeTools, SERVER_VERSION, toolError } from './protocol.mjs';
import { cacheTools, DEFAULT_PORT, DISCONNECTED, readCachedTools } from './settings.mjs';
import { openWebSocket, websocketAcceptKey } from './websocket.mjs';

const HELLO_TIMEOUT = 5_000;
const MAX_UNAUTHENTICATED = 8;
const MAX_PUBLIC_UNAUTHENTICATED = 64;
const DEVICE_CHECK_INTERVAL = 10_000;
const CALL_TIMEOUT = 120_000;
const TASK_TIMEOUT = 600_000;

export const toolTimeoutMs = name => name === 'browser_task' ? TASK_TIMEOUT : CALL_TIMEOUT;

function rejectUpgrade(socket, status, message, headers = []) {
  const body = JSON.stringify({ error: { message } });
  socket.on('error', () => socket.destroy());
  socket.end([
    `HTTP/1.1 ${status} ${STATUS_CODES[status]}`, 'Connection: close',
    'Content-Type: application/json', `Content-Length: ${Buffer.byteLength(body)}`, ...headers, '', body,
  ].join('\r\n'));
}

export function createHubCore({
  token, configDir, clientId = randomUUID(), onToolsChanged, log = () => {}, now = Date.now,
  publicMode = true, publicUrl, localPort = () => DEFAULT_PORT, trustProxy = false,
  trustedHops = 1, preferRealIp = false, multiUser = true,
}) {
  const sockets = new Set();
  const listeners = new Set(onToolsChanged ? [onToolsChanged] : []);
  const unauthenticated = new Map();
  const pending = new Map();
  const peers = new Map();
  const privateTools = new Map();
  const pairing = createPairing(token, now, publicMode);
  const deviceStore = createDeviceStore(configDir, log, { requireRegistration: multiUser });
  let warnedAboutProxy = false;
  let cachedTools = normalizeTools(readCachedTools(configDir));
  let cachedJson = JSON.stringify(cachedTools);
  let closing;

  function routeFor(user) {
    let registered;
    if (multiUser && user !== '*') {
      try {
        registered = new Set(deviceStore.list().filter(device => device.user === user).map(device => device.id));
      } catch (error) {
        // A failed lookup cannot prove that the user is eligible for the shared browser.
        return { error };
      }
    }
    let owned;
    let shared;
    for (const peer of peers.values()) {
      if (peer.user === user && registered?.has(peer.deviceId)) owned = peer;
      if (peer.user === '*') shared = peer;
    }
    return registered?.size ? { peer: owned, privateDeviceOffline: !owned } : { peer: shared };
  }

  function toolsFor(user, { peer, privateDeviceOffline, error }) {
    if (error) throw error;
    const cached = privateDeviceOffline || (peer && peer.user !== '*') ? privateTools.get(user) ?? [] : cachedTools;
    return listTools(peer?.tools ?? cached);
  }

  function updateTools(peer, tools) {
    if (!Array.isArray(tools)) return;
    const normalized = normalizeTools(tools);
    peer.tools = normalized;
    if (peer.user !== '*') {
      privateTools.set(peer.user, normalized);
      return;
    }
    const nextJson = JSON.stringify(normalized);
    if (nextJson === cachedJson) return;
    cachedJson = nextJson;
    cachedTools = normalized;
    try {
      cacheTools(configDir, cachedTools);
    } catch {
      log('The Browser Renegade tool list could not be cached.');
    }
    for (const listener of listeners) listener(backend.list());
  }

  function issuePairing(options = {}) {
    const { user = '*', reuse = true } = typeof options === 'boolean' ? { reuse: options } : options;
    return pairing.issue(publicUrl ?? `http://localhost:${localPort()}`, reuse, multiUser ? user : '*');
  }

  function pairingInstructions(link, privateDeviceOffline) {
    const intro = privateDeviceOffline ? 'Your browser is offline. Open Chrome or pair again with this link. ' : '';
    return `${intro}To link a browser, open Browser Renegade > Settings > Advanced > Agent access, choose Hub with pairing link, and paste: ${link} (valid for 10 minutes).`;
  }

  function disconnectedError(user, { peer, privateDeviceOffline, error } = routeFor(user)) {
    if (error) return toolError(error.message);
    return toolError((publicMode || privateDeviceOffline) && !peer
      ? pairingInstructions(issuePairing({ user }).link, privateDeviceOffline) : DISCONNECTED);
  }

  function statusFor(user, route) {
    const { peer, privateDeviceOffline } = route;
    const status = {
      extensionConnected: Boolean(peer),
      extensionVersion: peer?.version ?? null,
      serverVersion: SERVER_VERSION,
      tools: toolsFor(user, route).length,
    };
    if (privateDeviceOffline) status.privateDeviceOffline = true;
    if ((publicMode || privateDeviceOffline) && !peer) {
      const { link, expiresAt } = issuePairing({ user });
      status.pairing = { link, expiresAt };
    }
    return status;
  }

  function disconnect(peer) {
    clearInterval(peer.deviceCheckTimer);
    if (peers.get(peer.deviceId) === peer) peers.delete(peer.deviceId);
    for (const call of pending.values()) {
      if (call.peer === peer) call.finish(disconnectedError(call.user));
    }
  }

  function closeDevice(peer, code) {
    disconnect(peer);
    peer.close(code);
  }

  function deviceStoreError(peer, error) {
    if (!error.status) log('The Browser Renegade device store could not be accessed.');
    peer.deviceStoreFailed = true;
    closeDevice(peer, error.status === 503 ? 1013 : 4500);
  }

  function accessDeviceStore(peer, access) {
    try {
      return access();
    } catch (error) {
      deviceStoreError(peer, error);
    }
  }

  function writeDeviceStore(peer, write) {
    return write.catch(error => deviceStoreError(peer, error));
  }

  function checkDevice(peer) {
    if (!peer.deviceId) return true;
    const revoked = accessDeviceStore(peer, () => deviceStore.isRevoked(peer.deviceId));
    if (revoked) closeDevice(peer, 4403);
    return revoked === false;
  }

  async function revokeDevice(deviceId, requester) {
    await deviceStore.revoke(deviceId);
    const peer = peers.get(deviceId);
    if (!peer) return;
    if (peer === requester) peer.send({ type: 'unlinked' });
    closeDevice(peer, 4403);
  }

  function connectionLimits(request) {
    let address = request.socket.remoteAddress;
    let socketLimit = 4;
    let pairLimit = 10;
    const { 'x-forwarded-for': forwardedFor, 'x-real-ip': realIp } = request.headers;
    if (trustProxy) {
      const real = preferRealIp && realIp?.trim();
      const forwarded = real && isIP(real) ? real : forwardedFor?.split(',').at(-trustedHops)?.trim();
      if (forwarded && isIP(forwarded)) address = forwarded;
    } else if (publicMode && hasForwardingHeaders(request.headers)) {
      socketLimit = 32;
      pairLimit = 100;
      if (!warnedAboutProxy) {
        warnedAboutProxy = true;
        log('Proxy headers were received with trust disabled. The hub uses the socket address with raised per-address limits. Use --trust-proxy behind a trusted proxy.');
      }
    }
    return { address, socketLimit, pairLimit };
  }

  function atSocketLimit(address, socketLimit) {
    if (!publicMode) return unauthenticated.size >= MAX_UNAUTHENTICATED;
    if (unauthenticated.size >= MAX_PUBLIC_UNAUTHENTICATED) return true;
    let sameAddress = 0;
    for (const source of unauthenticated.values()) {
      if (source === address && ++sameAddress === socketLimit) return true;
    }
    return false;
  }

  function handleUpgrade(request, socket, head) {
    if (closing) return socket.destroy();
    if ((!publicMode && !isLocalHost(request.headers.host, request.socket.localPort)) || !isExtensionOrigin(request.headers.origin)) {
      return rejectUpgrade(socket, 403, publicMode
        ? 'The WebSocket upgrade requires a Chrome extension origin.'
        : 'The WebSocket upgrade requires a loopback Host header and a Chrome extension origin.');
    }
    if (request.url !== '/extension') return rejectUpgrade(socket, 404, 'This WebSocket endpoint does not exist.');
    const acceptKey = websocketAcceptKey(request.headers);
    if (request.method !== 'GET' || !acceptKey) {
      return rejectUpgrade(socket, 400, 'The WebSocket upgrade is invalid.', ['Sec-WebSocket-Version: 13']);
    }
    const { address, socketLimit, pairLimit } = connectionLimits(request);
    if (atSocketLimit(address, socketLimit)) {
      return rejectUpgrade(socket, 503, 'Too many extension connections are awaiting authentication.');
    }

    const nonce = newNonce();
    let helloTimer;
    let authPending = false;
    sockets.add(socket);
    const peer = openWebSocket(socket, acceptKey, { onText, onClose });
    unauthenticated.set(peer, address);
    helloTimer = setTimeout(() => peer.close(4401), HELLO_TIMEOUT);
    helloTimer.unref();
    peer.send({ type: 'challenge', nonce, serverVersion: SERVER_VERSION, pairing: Boolean(token) });
    peer.receive(head);

    function onClose() {
      sockets.delete(socket);
      clearTimeout(helloTimer);
      unauthenticated.delete(peer);
      disconnect(peer);
      if (peer.deviceId && !peer.deviceStoreFailed) {
        void deviceStore.seen(peer.deviceId, now(), 0).catch(error => {
          if (!error.status) log('The Browser Renegade device store could not be updated.');
        });
      }
    }

    async function handlePair(message) {
      const accepted = await writeDeviceStore(peer,
        pairing.accept(message.code, user => deviceStore.create(message.name, now(), multiUser ? user : undefined), address, pairLimit));
      if (!accepted) return;
      const { device, closeCode } = accepted;
      if (device) peer.send({
        type: 'paired', deviceId: device.id, deviceToken: deriveDeviceToken(token, device.id), name: device.name,
      });
      peer.close(closeCode);
    }

    async function handleDeviceHello(message, key) {
      const seen = await writeDeviceStore(peer, deviceStore.seen(message.deviceId, now()));
      if (seen === undefined) return;
      if (!seen) return peer.close(4403);
      authenticate(message, key, multiUser ? seen.user : undefined);
    }

    function handleHello(message) {
      if (authPending) return;
      if (message?.type === 'pair' && token) {
        authPending = true;
        void handlePair(message);
        return;
      }
      if (message?.type !== 'hello' || !isNonce(message.nonce)) return peer.close(4401);

      const { deviceId } = message;
      let key = token;
      if (deviceId !== undefined) {
        if (!isDeviceId(deviceId)) return peer.close(4401);
        key = deriveDeviceToken(token, deviceId);
      }
      if (!secretMatches(proof(key, 'ext', nonce, message.nonce), message.proof)) return peer.close(4401);
      if (deviceId) {
        authPending = true;
        void handleDeviceHello(message, key);
      } else authenticate(message, key);
    }

    function authenticate(message, key, user = '*') {
      if (!peer.send({ type: 'welcome', proof: proof(key, 'hub', nonce, message.nonce), serverVersion: SERVER_VERSION })) return;
      if (message.deviceId) {
        peer.deviceId = message.deviceId;
        peer.deviceCheckTimer = setInterval(() => checkDevice(peer), DEVICE_CHECK_INTERVAL);
        peer.deviceCheckTimer.unref();
      }
      clearTimeout(helloTimer);
      helloTimer = undefined;
      unauthenticated.delete(peer);
      peer.authenticate();
      const previous = multiUser ? peers.get(peer.deviceId) : peers.values().next().value;
      peer.version = typeof message.version === 'string' ? message.version : null;
      peer.user = user;
      // Reinsertion moves a reconnecting device to the newest position.
      peers.delete(peer.deviceId);
      peers.set(peer.deviceId, peer);
      if (previous) {
        disconnect(previous);
        previous.close(4409);
      }
    }

    function onText(text) {
      let message;
      try {
        message = JSON.parse(text);
      } catch {
        peer.close(helloTimer ? 4401 : 1007);
        return;
      }
      if (helloTimer) return handleHello(message);

      if (peers.get(peer.deviceId) !== peer || !isObject(message)) return;
      const call = pending.get(message.id);
      switch (message.type) {
        case 'unlink':
          if (peer.deviceId && !peer.unlinkPending) {
            peer.unlinkPending = true;
            void writeDeviceStore(peer, revokeDevice(peer.deviceId, peer));
          }
          break;
        case 'ping':
          peer.send({ type: 'pong' });
          break;
        case 'tools':
          updateTools(peer, message.tools);
          break;
        case 'progress':
          if (call?.peer === peer && typeof message.message === 'string') call.onProgress?.(message.message);
          break;
        case 'result':
          if (call?.peer === peer) {
            call.finish(Array.isArray(message.content)
              ? { content: message.content, isError: message.isError === true }
              : toolError('The Browser Renegade extension returned an invalid tool result.'));
          }
          break;
      }
    }
  }

  const backend = {
    // listTools hides internal crb_ tools. The host can still call them directly.
    list({ user = '*' } = {}) {
      return toolsFor(user, routeFor(user));
    },
    issuePairing,
    devices: () => deviceStore.list().map(device => ({
      ...device, ...(multiUser ? { user: device.user ?? '*' } : {}), connected: peers.has(device.id),
    })),
    revoke: revokeDevice,
    status({ user = '*' } = {}) {
      return statusFor(user, routeFor(user));
    },
    async call(name, args, {
      clientName = 'Browser Renegade client', clientId: scope = clientId, signal, onProgress, timeoutMs = toolTimeoutMs(name),
      user = '*',
    } = {}) {
      if (signal?.aborted) return;
      let route = routeFor(user);
      if (route.error) return toolError(route.error.message);
      if (name === 'browser_status') {
        const status = statusFor(user, route);
        const content = [{ type: 'text', text: JSON.stringify(status) }];
        if (status.pairing) content.push({ type: 'text', text: pairingInstructions(status.pairing.link, route.privateDeviceOffline) });
        return { content, isError: false };
      }
      while (route.peer && !checkDevice(route.peer)) route = routeFor(user);
      const { peer } = route;
      if (!peer) return disconnectedError(user, route);
      const id = randomUUID();
      return new Promise(resolve => {
        const timer = setTimeout(() => {
          peer.send({ type: 'cancel', id });
          finish(toolError(`The ${name} tool call timed out after ${timeoutMs / 60_000} minutes.`));
        }, timeoutMs);
        timer.unref();

        function finish(result) {
          pending.delete(id);
          clearTimeout(timer);
          signal?.removeEventListener('abort', abort);
          resolve(result);
        }

        function abort() {
          peer.send({ type: 'cancel', id });
          finish();
        }

        pending.set(id, { peer, finish, onProgress, user });
        signal?.addEventListener('abort', abort, { once: true });
        if (!peer.send({ type: 'call', id, name, args, client: { name: clientName, id: scope } })) {
          finish(toolError('The Browser Renegade extension could not receive this tool call.'));
        }
      });
    },
  };

  return {
    ...backend,
    handleUpgrade,
    onToolsChanged(listener) {
      listeners.add(listener);
      return () => listeners.delete(listener);
    },
    close() {
      closing ??= Promise.all([...sockets].map(socket => new Promise(resolve => {
        socket.once('close', resolve);
        socket.destroy();
      }))).then(() => listeners.clear());
      return closing;
    },
  };
}
