// Vendored from LLM_browser/mcp-server/protocol.mjs.
export const SERVER_VERSION = '0.1.0';
export const PROTOCOL_VERSIONS = ['2025-06-18', '2025-03-26'];
export const isObject = value => value !== null && typeof value === 'object' && !Array.isArray(value);
export const isRequestId = value => typeof value === 'string' || Number.isInteger(value);
export const toolError = text => ({ content: [{ type: 'text', text }], isError: true });
export const rpcError = (id, code, message) => ({ jsonrpc: '2.0', id, error: { code, message } });
const rpcResult = (id, result) => ({ jsonrpc: '2.0', id, result });

export function notification(method, params) {
  return params ? { jsonrpc: '2.0', method, params } : { jsonrpc: '2.0', method };
}

export function normalizeTools(tools) {
  if (!Array.isArray(tools)) return [];
  const names = new Set(['browser_status']);
  return tools.flatMap(tool => {
    if (!isObject(tool) || typeof tool.name !== 'string' || !tool.name ||
        names.has(tool.name) || !isObject(tool.inputSchema)) return [];
    names.add(tool.name);
    const { name, description = '', inputSchema } = tool;
    return [{ name, description: typeof description === 'string' ? description : '', inputSchema }];
  });
}

export function listTools(tools) {
  return [{
    name: 'browser_status',
    description: 'Check whether Browser Renegade is connected and see the available tool count.',
    inputSchema: { type: 'object', properties: {} },
  }, ...tools.filter(tool => !tool.name.startsWith('crb_'))];
}

export function toOpenAITool({ name, description, inputSchema }) {
  return { type: 'function', function: { name, description, parameters: inputSchema } };
}

export function isRpcMessage(message) {
  return isObject(message) && message.jsonrpc === '2.0' &&
    (!('id' in message) || isRequestId(message.id)) &&
    (typeof message.method === 'string' || ('id' in message && ('result' in message || 'error' in message)));
}

export function createRpcPeer(backend, { listChanged = false, onInitialize = () => {}, clientId } = {}) {
  const pending = new Map();
  let clientName = 'MCP client';

  return {
    close() {
      for (const controller of pending.values()) controller.abort();
    },
    async handle(message, { signal, notify } = {}) {
      if (!isRpcMessage(message)) return rpcError(null, -32600, 'The JSON-RPC message is invalid.');
      const { id, method, params } = message;
      if (id === undefined) {
        if (method === 'notifications/cancelled') pending.get(params?.requestId)?.abort();
        return;
      }
      switch (method) {
        case undefined:
          return;
        case 'initialize': {
          const version = PROTOCOL_VERSIONS.includes(params?.protocolVersion)
            ? params.protocolVersion
            : PROTOCOL_VERSIONS[0];
          if (typeof params?.clientInfo?.name === 'string') clientName = params.clientInfo.name;
          onInitialize(version);
          return rpcResult(id, {
            protocolVersion: version,
            capabilities: { tools: listChanged ? { listChanged: true } : {} },
            serverInfo: { name: 'browser-renegade', version: SERVER_VERSION },
          });
        }
        case 'ping':
          return rpcResult(id, {});
        case 'tools/list':
          return rpcResult(id, { tools: await backend.list() });
        case 'tools/call': {
          if (!isToolCall(params)) return rpcError(id, -32602, 'Provide a tool name and an optional arguments object.');
          if (pending.has(id)) return rpcError(id, -32600, 'This request ID already has a tool call in progress.');
          const controller = new AbortController();
          const abort = () => controller.abort();
          if (signal?.aborted) abort();
          else signal?.addEventListener('abort', abort, { once: true });
          const progressToken = params._meta?.progressToken;
          let progress = 0;
          const onProgress = notify && isRequestId(progressToken)
            ? message => notify(notification('notifications/progress', { progressToken, progress: ++progress, message }))
            : undefined;
          pending.set(id, controller);
          try {
            const result = await backend.call(params.name, params.arguments ?? {}, {
              clientName, clientId, signal: controller.signal, onProgress,
            });
            if (!controller.signal.aborted) return rpcResult(id, result);
          } finally {
            pending.delete(id);
            signal?.removeEventListener('abort', abort);
          }
          return;
        }
        default:
          return rpcError(id, -32601, 'The requested MCP method is not supported.');
      }
    },
  };
}

export function isToolCall(params) {
  return isObject(params) && typeof params.name === 'string' && params.name.length > 0 &&
    (params.arguments === undefined || isObject(params.arguments));
}
