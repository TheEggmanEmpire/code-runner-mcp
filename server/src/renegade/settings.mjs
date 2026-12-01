// Vendored from LLM_browser/mcp-server/settings.mjs.
import { randomBytes, randomUUID } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { join } from 'node:path';

export const DEFAULT_PORT = 47821;
export const MISSING_TOKEN = 'Copy the token from Settings > Advanced > Agent access, then run browser-renegade-mcp token --set.';
export const DISCONNECTED = 'Open Chrome and enable Settings > Advanced > Agent access to connect the Browser Renegade extension.';
export const isValidToken = token => typeof token === 'string' && token.length >= 32 && !/[^A-Za-z0-9_-]/.test(token);

export function validatePort(value) {
  const port = Number(value);
  if (!/^\d+$/.test(value) || port < 1024 || port > 65535) {
    throw new Error('The port must be an integer from 1024 to 65535.');
  }
  return port;
}

export function configDirectory() {
  const base = process.platform === 'win32'
    ? process.env.APPDATA || join(homedir(), 'AppData', 'Roaming')
    : process.env.XDG_CONFIG_HOME || join(homedir(), '.config');
  return join(base, 'browser-renegade');
}

export function readToken(configDir) {
  try {
    return readFileSync(join(configDir, 'token'), 'utf8').trim();
  } catch (error) {
    if (error.code !== 'ENOENT') throw error;
    return '';
  }
}

export function writeToken(configDir) {
  const path = join(configDir, 'token');
  mkdirSync(configDir, { recursive: true, mode: 0o700 });
  try {
    writeFileSync(path, randomBytes(32).toString('base64url') + '\n', { mode: 0o600, flag: 'wx' });
  } catch (error) {
    if (error.code !== 'EEXIST') throw error;
  }
  chmodSync(path, 0o600);
  const token = readToken(configDir);
  if (!token) throw new Error('The token file is empty. Copy your extension token into it.');
  return token;
}

export function setToken(configDir, token) {
  if (!isValidToken(token)) {
    throw new Error('The token must contain at least 32 base64url characters (A-Z, a-z, 0-9, _ and -).');
  }
  mkdirSync(configDir, { recursive: true, mode: 0o700 });
  const temporaryPath = join(configDir, `token-${randomUUID()}.tmp`);
  try {
    writeFileSync(temporaryPath, token + '\n', { mode: 0o600, flag: 'wx' });
    renameSync(temporaryPath, join(configDir, 'token'));
  } finally {
    rmSync(temporaryPath, { force: true });
  }
}

export function readCachedTools(configDir) {
  if (!configDir) return [];
  try {
    return JSON.parse(readFileSync(join(configDir, 'tools.json'), 'utf8'));
  } catch {
    return [];
  }
}

export function cacheTools(configDir, tools) {
  if (!configDir) return;
  mkdirSync(configDir, { recursive: true, mode: 0o700 });
  const temporaryPath = join(configDir, `tools-${randomUUID()}.tmp`);
  try {
    writeFileSync(temporaryPath, JSON.stringify(tools) + '\n', { mode: 0o600 });
    renameSync(temporaryPath, join(configDir, 'tools.json'));
  } finally {
    rmSync(temporaryPath, { force: true });
  }
}
