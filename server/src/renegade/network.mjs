// Vendored from LLM_browser/mcp-server/network.mjs.
export function isLocalHost(host, port) {
  return typeof host === 'string' && (host === `127.0.0.1:${port}` || host.toLowerCase() === `localhost:${port}`);
}

export function isLoopbackAddress(address) {
  return address === '::1' || /^(?:::ffff:)?127\.(?:\d{1,3}\.){2}\d{1,3}$/i.test(address);
}

export function hasForwardingHeaders(headers) {
  return ['x-forwarded-for', 'x-real-ip', 'forwarded'].some(name => headers[name] !== undefined);
}

export function isExtensionOrigin(origin) {
  return typeof origin === 'string' && /^chrome-extension:\/\/[a-z0-9-]+$/i.test(origin);
}
