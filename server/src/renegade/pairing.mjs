// Vendored from LLM_browser/mcp-server/pairing.mjs.
import { createHmac } from 'node:crypto';
import { newNonce, secretMatches, sha256Hex } from './auth.mjs';

const ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const TEN_MINUTES = 600_000;
const REUSE_WINDOW = 300_000;
const MAX_CODES = 5;
const MAX_SCOPED_CODES = 500;
const LOCAL_FAILURE_LIMIT = 31;
const PUBLIC_FAILURE_LIMIT = 500;
export function createPairing(token, now, publicMode = false) {
  let codes = [];
  let failures = [];

  function limited(address, sourceLimit) {
    const ceiling = publicMode ? PUBLIC_FAILURE_LIMIT : LOCAL_FAILURE_LIMIT;
    return failures.length >= ceiling ||
      (publicMode && failures.filter(attempt => attempt.address === address).length >= sourceLimit);
  }

  function codeFor(nonce) {
    const bytes = createHmac('sha256', token).update(`browser-renegade pairing v1|${nonce}`).digest();
    return Array.from(bytes.subarray(0, 12), byte => ALPHABET[byte & 31]).join('');
  }

  function discardExpired(time) {
    codes = codes.filter(entry => entry.expiresAt > time);
  }

  function mint(time, user) {
    // Retain a hash and a random seed. The hub can recreate the display code for a recent request.
    const nonce = newNonce();
    const entry = { nonce, hash: sha256Hex(codeFor(nonce)), expiresAt: time + TEN_MINUTES, user };
    if (codes.filter(code => code.user === user).length >= MAX_CODES) {
      codes.splice(codes.findIndex(code => code.user === user), 1);
    }
    if (codes.length >= MAX_SCOPED_CODES) codes.shift();
    codes.push(entry);
    return entry;
  }

  return {
    issue(origin, reuse = true, user = '*') {
      const time = now();
      discardExpired(time);
      const recent = reuse ? codes.filter(code => code.user === user && !code.claimed).at(-1) : undefined;
      const entry = recent?.expiresAt > time + REUSE_WINDOW ? recent : mint(time, user);
      const code = codeFor(entry.nonce).match(/.{4}/g).join('-');
      return { code, link: `${origin}/#${code}`, expiresAt: entry.expiresAt };
    },
    async accept(code, createDevice, address, sourceLimit = 10) {
      const time = now();
      failures = failures.filter(attempt => time - attempt.time < TEN_MINUTES);
      if (limited(address, sourceLimit)) return { closeCode: 4429 };
      discardExpired(time);
      const normalized = typeof code === 'string' ? code.toUpperCase().replace(/[\s-]/g, '') : '';
      const hash = sha256Hex(normalized);
      const match = codes.find(entry => !entry.claimed && secretMatches(entry.hash, hash));
      if (!match) {
        failures.push({ time, address });
        return { closeCode: limited(address, sourceLimit) ? 4429 : 4402 };
      }
      match.claimed = true;
      try {
        const device = await createDevice(match.user);
        codes = codes.filter(entry => entry !== match);
        return { closeCode: 4100, device };
      } finally {
        match.claimed = false;
      }
    },
  };
}
