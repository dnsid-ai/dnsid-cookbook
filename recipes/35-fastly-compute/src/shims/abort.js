// A minimal AbortController and AbortSignal for Fastly Compute, which doesn't build them ("we don't support aborting
// fetches yet"). The DNSid SDK's verification budget creates an AbortController and combines signals with
// AbortSignal.any and AbortSignal.timeout; this provides exactly that. It can't cancel a Fastly fetch: the verifier
// bounds time with per-backend timeouts and by racing each fetch against its deadline. Installed only where the
// platform has no AbortController of its own.

function abortError(message = "This operation was aborted") {
  const error = new Error(message);
  error.name = "AbortError";
  return error;
}

function timeoutError() {
  const error = new Error("The operation timed out");
  error.name = "TimeoutError";
  return error;
}

const pendingTimeouts = new Set();

/** Clears the timers AbortSignal.timeout() armed, so none outlives the response (a pending timer keeps the sandbox up). */
export function cancelPendingTimeouts() {
  for (const handle of pendingTimeouts) clearTimeout(handle);
  pendingTimeouts.clear();
}

export class PolyfillAbortSignal {
  constructor() {
    this.aborted = false;
    this.reason = undefined;
    this.onabort = null;
    this._listeners = [];
  }

  addEventListener(type, listener, options) {
    if (type !== "abort" || typeof listener !== "function") return;
    if (this._listeners.some(entry => entry.listener === listener)) return;
    this._listeners.push({ listener, once: Boolean(options && options.once) });
  }

  removeEventListener(type, listener) {
    if (type !== "abort") return;
    this._listeners = this._listeners.filter(entry => entry.listener !== listener);
  }

  throwIfAborted() {
    if (this.aborted) throw this.reason;
  }

  _abort(reason) {
    if (this.aborted) return;
    this.aborted = true;
    this.reason = reason === undefined ? abortError() : reason;
    const event = { type: "abort", target: this };
    const listeners = this._listeners;
    this._listeners = listeners.filter(entry => !entry.once);
    if (typeof this.onabort === "function") {
      try { this.onabort(event); } catch { /* a listener's error doesn't stop the others */ }
    }
    for (const { listener } of listeners) {
      try { listener.call(this, event); } catch { /* as above */ }
    }
  }

  static abort(reason) {
    const signal = new PolyfillAbortSignal();
    signal._abort(reason);
    return signal;
  }

  static timeout(ms) {
    const signal = new PolyfillAbortSignal();
    const handle = setTimeout(() => {
      pendingTimeouts.delete(handle);
      signal._abort(timeoutError());
    }, Math.max(0, Number(ms) || 0));
    pendingTimeouts.add(handle);
    return signal;
  }

  static any(signals) {
    const combined = new PolyfillAbortSignal();
    const list = Array.from(signals);
    const already = list.find(signal => signal.aborted);
    if (already) {
      combined._abort(already.reason);
      return combined;
    }
    for (const signal of list) {
      signal.addEventListener("abort", () => combined._abort(signal.reason), { once: true });
    }
    return combined;
  }
}

export class PolyfillAbortController {
  constructor() {
    this.signal = new PolyfillAbortSignal();
  }

  abort(reason) {
    this.signal._abort(reason);
  }
}

/** Installs the polyfill on globalThis unless the runtime already has AbortController. Returns whether it did. */
export function installAbortPolyfill(target = globalThis) {
  if (typeof target.AbortController === "function" && typeof target.AbortSignal?.any === "function") return false;
  target.AbortController = PolyfillAbortController;
  target.AbortSignal = PolyfillAbortSignal;
  return true;
}

installAbortPolyfill();
