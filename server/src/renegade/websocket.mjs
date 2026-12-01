// Vendored from LLM_browser/mcp-server/websocket.mjs.
import { createHash, randomBytes } from 'node:crypto';

export const MAX_FRAME_SIZE = 16 * 1024 * 1024;
const AUTH_FRAME_SIZE = 64 * 1024;
const MAX_MESSAGE_SIZE = 32 * 1024 * 1024;
const VALID_OPCODES = new Set([0, 1, 2, 8, 9, 10]);
const WS_GUID = '258EAFA5-E914-47DA-95CA-C5AB0DC85B11';

function frameError(message, closeCode = 1002) {
  return Object.assign(new Error(message), { closeCode });
}

export function encodeFrame(opcode, data = Buffer.alloc(0), { mask = false, fin = true } = {}) {
  const payload = Buffer.isBuffer(data) ? data : Buffer.from(data);
  if (payload.length > MAX_FRAME_SIZE) throw frameError('The WebSocket frame is too large.', 1009);
  const lengthBytes = payload.length < 126 ? 0 : payload.length <= 0xffff ? 2 : 8;
  const lengthCode = lengthBytes === 8 ? 127 : lengthBytes === 2 ? 126 : payload.length;
  const headerSize = 2 + lengthBytes + (mask ? 4 : 0);
  const frame = Buffer.allocUnsafe(headerSize + payload.length);
  frame[0] = (fin ? 0x80 : 0) | opcode;
  frame[1] = (mask ? 0x80 : 0) | lengthCode;
  if (lengthBytes === 2) frame.writeUInt16BE(payload.length, 2);
  if (lengthBytes === 8) frame.writeBigUInt64BE(BigInt(payload.length), 2);
  payload.copy(frame, headerSize);
  if (mask) {
    const key = randomBytes(4);
    key.copy(frame, headerSize - 4);
    for (let i = 0; i < payload.length; i++) frame[headerSize + i] ^= key[i % 4];
  }
  return frame;
}

export function createFrameDecoder({ expectMasked = false, onFrame, authenticated = () => true }) {
  const header = Buffer.alloc(14);
  let headerSize = 2;
  let headerOffset = 0;
  let payload;
  let payloadOffset = 0;
  let opcode;
  let fin;
  let maskOffset;
  let fragment;

  function parseHeader() {
    fin = Boolean(header[0] & 0x80);
    opcode = header[0] & 0x0f;
    const lengthCode = header[1] & 0x7f;
    const lengthBytes = lengthCode === 126 ? 2 : lengthCode === 127 ? 8 : 0;
    const masked = Boolean(header[1] & 0x80);
    if ((header[0] & 0x70) || !VALID_OPCODES.has(opcode) || masked !== expectMasked) {
      throw frameError('The WebSocket frame header is invalid.');
    }
    if (opcode >= 8 && (!fin || lengthCode > 125)) {
      throw frameError('The WebSocket control frame is invalid.');
    }
    maskOffset = masked ? 2 + lengthBytes : 0;
    headerSize = 2 + lengthBytes + (masked ? 4 : 0);
  }

  function startPayload() {
    const lengthCode = header[1] & 0x7f;
    let length = lengthCode;
    if (lengthCode === 126) {
      length = header.readUInt16BE(2);
      if (length < 126) throw frameError('The WebSocket frame length is invalid.');
    } else if (lengthCode === 127) {
      const extendedLength = header.readBigUInt64BE(2);
      if (extendedLength >> 63n || extendedLength < 65536n) {
        throw frameError('The WebSocket frame length is invalid.');
      }
      length = Number(extendedLength);
    }
    const isAuthenticated = authenticated();
    const frameLimit = isAuthenticated ? MAX_FRAME_SIZE : AUTH_FRAME_SIZE;
    const messageLimit = isAuthenticated ? MAX_MESSAGE_SIZE : AUTH_FRAME_SIZE;
    if (length > frameLimit) throw frameError('The WebSocket frame is too large.', 1009);
    if (opcode < 8 && (opcode === 0) !== Boolean(fragment)) {
      throw frameError('The WebSocket fragmentation sequence is invalid.');
    }
    if (opcode === 0 && fragment.length + length > messageLimit) {
      throw frameError('The WebSocket message is too large.', 1009);
    }
    payload = Buffer.allocUnsafe(length);
  }

  function finishPayload() {
    if (maskOffset) {
      for (let i = 0; i < payload.length; i++) payload[i] ^= header[maskOffset + i % 4];
    }
    const frame = { opcode, payload };
    headerSize = 2;
    headerOffset = 0;
    payload = undefined;
    payloadOffset = 0;
    if (opcode >= 8 || (fin && opcode !== 0)) {
      return onFrame(frame);
    } else if (opcode !== 0) {
      fragment = { opcode, parts: [frame.payload], length: frame.payload.length };
    } else {
      if (frame.payload.length) fragment.parts.push(frame.payload);
      fragment.length += frame.payload.length;
      if (fin) {
        const message = { opcode: fragment.opcode, payload: Buffer.concat(fragment.parts, fragment.length) };
        fragment = undefined;
        return onFrame(message);
      }
    }
  }

  return {
    push(chunk) {
      let offset = 0;
      while (offset < chunk.length) {
        if (!payload) {
          const count = Math.min(headerSize - headerOffset, chunk.length - offset);
          chunk.copy(header, headerOffset, offset, offset + count);
          headerOffset += count;
          offset += count;
          if (headerOffset === 2) parseHeader();
          if (headerOffset < headerSize) continue;
          startPayload();
        }
        const count = Math.min(payload.length - payloadOffset, chunk.length - offset);
        chunk.copy(payload, payloadOffset, offset, offset + count);
        payloadOffset += count;
        offset += count;
        if (payloadOffset === payload.length && finishPayload() === false) return;
      }
    },
  };
}

export function websocketAcceptKey(headers) {
  const key = headers['sec-websocket-key'];
  const connection = headers.connection?.toLowerCase().split(/\s*,\s*/);
  if (!connection?.includes('upgrade') || headers.upgrade?.toLowerCase() !== 'websocket' ||
      headers['sec-websocket-version'] !== '13' || !/^[A-Za-z0-9+/]{22}==$/.test(key)) return null;
  return createHash('sha1').update(key + WS_GUID).digest('base64');
}

export function openWebSocket(socket, acceptKey, { onText, onClose }) {
  const utf8 = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true });
  let authenticated = false;
  let closed = false;
  let closeTimer;

  function closeWith(payload) {
    if (closed) return;
    closed = true;
    socket.end(encodeFrame(8, payload));
    closeTimer = setTimeout(() => socket.destroy(), 1000);
    closeTimer.unref();
  }

  function close(code) {
    const payload = Buffer.alloc(2);
    payload.writeUInt16BE(code);
    closeWith(payload);
  }

  function decodeText(payload) {
    try {
      return utf8.decode(payload);
    } catch {
      throw frameError('The WebSocket text is not valid UTF-8.', 1007);
    }
  }

  function onFrame({ opcode, payload }) {
    switch (opcode) {
      case 1:
        onText(decodeText(payload));
        break;
      case 2:
        close(authenticated ? 1003 : 4401);
        break;
      case 8:
        if (payload.length === 1) throw frameError('The WebSocket close frame is invalid.');
        if (payload.length >= 2) {
          const code = payload.readUInt16BE();
          if (code < 1000 || [1004, 1005, 1006].includes(code) || (code > 1014 && code < 3000) || code > 4999) {
            throw frameError('The WebSocket close code is invalid.');
          }
          decodeText(payload.subarray(2));
        }
        closeWith(payload);
        break;
      case 9:
        socket.write(encodeFrame(10, payload));
        break;
    }
    return !closed;
  }

  const decoder = createFrameDecoder({ expectMasked: true, onFrame, authenticated: () => authenticated });
  function receive(chunk) {
    if (closed) return;
    try {
      decoder.push(chunk);
    } catch (error) {
      close(error.closeCode ?? 1011);
    }
  }

  socket.on('data', receive);
  socket.on('error', () => socket.destroy());
  socket.once('close', () => {
    closed = true;
    clearTimeout(closeTimer);
    onClose();
  });
  socket.write([
    'HTTP/1.1 101 Switching Protocols', 'Upgrade: websocket', 'Connection: Upgrade',
    `Sec-WebSocket-Accept: ${acceptKey}`, '', '',
  ].join('\r\n'));

  return {
    receive,
    close,
    authenticate() { authenticated = true; },
    send(message) {
      if (closed || socket.destroyed) return false;
      const payload = Buffer.from(JSON.stringify(message));
      if (payload.length > MAX_MESSAGE_SIZE) return false;
      for (let offset = 0; offset < payload.length; offset += MAX_FRAME_SIZE) {
        const end = Math.min(offset + MAX_FRAME_SIZE, payload.length);
        socket.write(encodeFrame(offset ? 0 : 1, payload.subarray(offset, end), { fin: end === payload.length }));
      }
      return true;
    },
  };
}
