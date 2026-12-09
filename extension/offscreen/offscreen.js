// Offscreen document hosting ONNX Runtime Web.
// Chrome forbids dynamic import() in extension service workers, which ONNX
// Runtime Web needs to start its WASM backend, so inference runs here and the
// service worker talks to it with runtime messages.
import * as ort from '../lib/ort/ort.wasm.bundle.min.mjs';
import { Engine } from '../lib/engine.js';

ort.env.wasm.wasmPaths = { wasm: chrome.runtime.getURL('lib/ort/ort-wasm-simd-threaded.wasm'), mjs: chrome.runtime.getURL('lib/ort/ort-wasm-simd-threaded.mjs') };
ort.env.wasm.numThreads = 1;
ort.env.wasm.proxy = false;

const engine = new Engine({
  ort,
  loadJson: async (p) => (await fetch(chrome.runtime.getURL(p))).json(),
  loadBinary: async (p) => new Uint8Array(await (await fetch(chrome.runtime.getURL(p))).arrayBuffer()),
});
engine.init().catch((e) => console.error('[SecondCursor] model init failed', e));

const ops = {
  async classifyMany({ urls, settings }) {
    const results = await engine.classifyMany(urls, { ...settings, sessionAllowed: new Set(settings.sessionAllowed || []) });
    return { results };
  },
  async status() {
    const t = performance.now();
    await engine.init();
    return { ok: true, model: engine.meta.model_name, initMs: Math.round(performance.now() - t) };
  },
  async clearCache() { engine.clearCache(); return { ok: true }; },
};

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.target !== 'offscreen') return false; // messages for the service worker
  const op = ops[msg.op];
  if (!op) return false;
  op(msg).then(sendResponse, (e) => sendResponse({ error: String(e?.message || e) }));
  return true;
});
