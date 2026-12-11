// One request's time budget. Fastly can't abort a fetch, so the budget is cooperative: every fetch is raced against the
// deadline, the SDK gets a signal that aborts at the deadline, and the deadline is checked again after every blocking
// host call (`new Backend()`) and before the origin is fetched.
import { deny } from "./errors.js";

export function createBudget({ now = () => Date.now(), budgetMs }) {
  const startedAt = now();
  const deadline = startedAt + budgetMs;
  const controller = new AbortController();
  const timeoutReason = deny("verification_timeout", `verification exceeded ${budgetMs} ms`);
  const timer = setTimeout(() => controller.abort(timeoutReason), budgetMs);

  const remaining = () => Math.max(0, deadline - now());

  return {
    startedAt,
    deadline,
    signal: controller.signal,
    remaining,
    elapsed: () => now() - startedAt,
    expired: () => now() >= deadline,
    /** Throws `verification_timeout` once the deadline has passed. */
    check(where) {
      if (now() >= deadline) throw deny("verification_timeout", `deadline passed ${where ?? ""}`.trim());
    },
    /** Resolves with the promise, or rejects with `verification_timeout` at the deadline (or at `capMs`, if sooner). */
    race(promise, capMs) {
      const ms = Math.min(remaining(), capMs ?? Infinity);
      let handle;
      const expiry = new Promise((_, reject) => {
        handle = setTimeout(() => reject(deny("verification_timeout", `no answer within ${ms} ms`)), ms);
      });
      return Promise.race([promise, expiry]).finally(() => clearTimeout(handle));
    },
    dispose() {
      clearTimeout(timer);
    }
  };
}
