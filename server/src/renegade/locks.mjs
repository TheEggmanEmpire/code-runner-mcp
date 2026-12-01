// Vendored from LLM_browser/mcp-server/locks.mjs.
// Keep the function self-contained. The standalone bundle embeds its source.
export function acquireDirectoryLock(fs, lock, token, staleMs) {
  const stat = path => fs.statSync(path, { throwIfNoEntry: false });
  const marker = '/owner';
  const remove = path => fs.rmSync(path, { recursive: true, force: true });

  function read(path) {
    const info = stat(path);
    if (info === undefined) return;
    try {
      const owner = JSON.parse(fs.readFileSync(path + marker, 'utf8'));
      if (typeof owner?.token === 'string' && Number.isFinite(owner.time)) return owner;
    } catch (error) {
      if (error.code === 'ENOENT' || error instanceof SyntaxError) {}
      else throw error;
    }
    return { token: info.ino, time: info.mtimeMs };
  }

  function moveAside(suffix, canRemove) {
    const aside = lock + '-' + token + suffix;
    try { fs.renameSync(lock, aside); } catch (error) {
      if (error.code === 'ENOENT') return;
      throw error;
    }
    if (canRemove(read(aside))) {
      remove(aside);
    } else if (stat(lock) === undefined) {
      try { fs.renameSync(aside, lock); } catch (error) {
        if (stat(lock) === undefined) throw error;
      }
    }
  }

  const current = read(lock);
  const isStale = owner => Date.now() - owner.time > staleMs;
  if (current) {
    if (isStale(current) === false) return;
    moveAside('-stale', moved => moved?.token === current.token && isStale(moved));
    if (stat(lock)) return;
  }

  const prepared = lock + '-' + token + '-new';
  fs.mkdirSync(prepared, { mode: 0o700 });
  try {
    fs.writeFileSync(prepared + marker, JSON.stringify({ token, time: Date.now() }), { mode: 0o600 });
    try { fs.renameSync(prepared, lock); } catch (error) {
      if (stat(lock)) return;
      throw error;
    }
  } finally { remove(prepared); }

  const owns = () => read(lock)?.token === token;
  return { owns, release() { if (owns()) moveAside('-released', moved => moved?.token === token); } };
}
