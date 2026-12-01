// Vendored from LLM_browser/mcp-server/devices.mjs.
import { randomBytes, randomUUID } from 'node:crypto';
import * as fs from 'node:fs';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { acquireDirectoryLock } from './locks.mjs';

const MAX_REVOKED = 5000;
const STALE_LOCK_MS = 30_000;
const LOCK_WAIT_MS = 2_000;
const storeBusy = () => Object.assign(new Error('The device store is busy; try again.'), { status: 503 });
export const isDeviceId = value => typeof value === 'string' && value.length === 24 && /^d-[A-Za-z0-9_-]{22}$/.test(value);
const deviceName = value => (typeof value === 'string' ? value : '')
  .replace(/\p{Cc}/gu, '').trim().match(/^.{1,100}/su)?.[0] || 'Browser Renegade';

function fingerprint(stat) {
  return stat ? `${stat.mtimeMs}:${stat.size}:${stat.ctimeMs}:${stat.ino}` : '';
}

function parseStore(bytes) {
  const data = JSON.parse(bytes);
  if (!Array.isArray(data?.devices) || !Array.isArray(data.revoked) || !data.revoked.every(isDeviceId) ||
      !data.devices.every(device => isDeviceId(device?.id) && typeof device.name === 'string' &&
        (device.user === undefined || (typeof device.user === 'string' && device.user.length > 0)) &&
        Number.isFinite(device.created) && Number.isFinite(device.lastSeen))) {
    throw new SyntaxError('The device store has an invalid format.');
  }
  return data;
}

export function createDeviceStore(configDir, log = () => {}, { requireRegistration = false } = {}) {
  const path = configDir && join(configDir, 'devices.json');
  const lock = path && path + '.lock';
  let devices = new Map();
  let revoked = new Set();
  let loadedFingerprint;
  let reportedCorruption = false;

  function load() {
    if (!path) return;
    let revision = fingerprint(fs.statSync(path, { throwIfNoEntry: false }));
    if (revision === loadedFingerprint && !reportedCorruption) return;
    let data = { devices: [], revoked: [] };
    if (revision) {
      try {
        data = parseStore(fs.readFileSync(path, 'utf8'));
      } catch (error) {
        if (error.code === 'ENOENT') revision = '';
        else if (error instanceof SyntaxError) {
          const message = `The Browser Renegade device store at ${path} is corrupt. Fix or delete it, then try again.`;
          if (!reportedCorruption) log(message);
          reportedCorruption = true;
          throw Object.assign(new Error(message), { status: 500 });
        } else throw error;
      }
    }
    const mergedRevocations = new Set([...revoked, ...data.revoked]);
    revoked = new Set([...mergedRevocations].slice(-MAX_REVOKED));
    devices = new Map();
    for (const { id, name, created, lastSeen, user } of data.devices) {
      if (!revoked.has(id)) devices.set(id, { id, name, created, lastSeen, ...(user === undefined ? {} : { user }) });
    }
    loadedFingerprint = revision;
    reportedCorruption = false;
  }

  async function modify(update, waitMs = LOCK_WAIT_MS) {
    if (!path) return update();
    fs.mkdirSync(configDir, { recursive: true, mode: 0o700 });
    const deadline = performance.now() + waitMs;
    for (;;) {
      const lease = acquireDirectoryLock(fs, lock, randomUUID(), STALE_LOCK_MS);
      if (lease) {
        try {
          load();
          return update(lease);
        } finally {
          lease.release();
        }
      }
      const remaining = deadline - performance.now();
      if (remaining <= 0) throw storeBusy();
      await delay(Math.min(25, remaining));
    }
  }

  function save(nextDevices, nextRevoked, lease) {
    if (path) {
      const temporaryPath = join(configDir, `devices-${randomUUID()}.tmp`);
      try {
        fs.writeFileSync(temporaryPath, JSON.stringify({
          devices: [...nextDevices.values()], revoked: [...nextRevoked],
        }) + '\n', { mode: 0o600, flag: 'wx' });
        fs.chmodSync(temporaryPath, 0o600);
        if (!lease.owns()) throw storeBusy();
        fs.renameSync(temporaryPath, path);
        loadedFingerprint = fingerprint(fs.statSync(path));
      } finally {
        fs.rmSync(temporaryPath, { force: true });
      }
    }
    devices = nextDevices;
    revoked = nextRevoked;
  }

  function record(id, name, time, lease, user) {
    const previous = devices.get(id);
    const entry = { ...(previous ?? { id, name: deviceName(name), created: time }),
      lastSeen: Math.max(time, previous?.lastSeen ?? time) };
    if (user !== undefined) entry.user = user;
    save(new Map(devices).set(id, entry), revoked, lease);
    return entry;
  }

  return {
    list() { load(); return [...devices.values()]; },
    isRevoked(id) { load(); return revoked.has(id); },
    create: (name, time, user) => modify(lease => {
      let id;
      do { id = 'd-' + randomBytes(16).toString('base64url'); } while (devices.has(id) || revoked.has(id));
      return record(id, name, time, lease, user);
    }),
    seen: (id, time, waitMs) => modify(lease => {
      // A multi-user hub needs the stored owner before it can route this device.
      if (revoked.has(id) || (requireRegistration && !devices.has(id))) return false;
      return record(id, undefined, time, lease);
    }, waitMs),
    revoke: id => modify(lease => {
      if (revoked.has(id)) return;
      const nextDevices = new Map(devices);
      nextDevices.delete(id);
      const nextRevoked = new Set(revoked).add(id);
      if (nextRevoked.size > MAX_REVOKED) nextRevoked.delete(nextRevoked.values().next().value);
      save(nextDevices, nextRevoked, lease);
    }),
  };
}
