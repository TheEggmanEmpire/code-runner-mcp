// Vendored from LLM_browser/mcp-server/auth.mjs.
import { createHash, createHmac, randomBytes, timingSafeEqual } from 'node:crypto';

export const newNonce = () => randomBytes(32).toString('base64url');
export const isNonce = value => typeof value === 'string' && /^[A-Za-z0-9_-]{43}$/.test(value);
export const isClientId = value => typeof value === 'string' && /^[A-Za-z0-9._-]{1,64}$/.test(value);
export const sha256Hex = bytes => createHash('sha256').update(bytes).digest('hex');

export function proof(token, label, a, b) {
  return createHmac('sha256', token).update(`${label}|${a}|${b}`).digest('base64url');
}

export function deriveDeviceToken(token, deviceId) {
  return createHmac('sha256', token).update(`browser-renegade device v1|${deviceId}`).digest('base64url');
}

export function secretMatches(expected, supplied) {
  if (typeof expected !== 'string' || !expected || typeof supplied !== 'string') return false;
  const left = Buffer.from(expected);
  const right = Buffer.from(supplied);
  return left.length === right.length && timingSafeEqual(left, right);
}

export function requestProof(token, ts, nonce, method, path, body, clientId = '') {
  // client= is signed too, so a relayed request cannot be re-scoped to another tab group.
  return proof(token, 'req', `${ts}|${nonce}|${clientId}`, `${method} ${path} ${sha256Hex(body)}`);
}
