// A verifier decision to deny, with a stable reason code. Every code is listed in the README's troubleshooting table.

export class EdgeDenial extends Error {
  /**
   * @param {string} reason stable, lowercase reason code returned to the caller
   * @param {string} [detail] what was found, for the log line (never a secret or a signature)
   */
  constructor(reason, detail) {
    super(detail ? `${reason}: ${detail}` : reason);
    this.name = "EdgeDenial";
    this.reason = reason;
    this.detail = detail;
  }
}

export const deny = (reason, detail) => new EdgeDenial(reason, detail);

export const isDenial = error => error instanceof EdgeDenial;

/** A short, single-line description of any thrown value, for log lines. */
export function describe(error) {
  const text = error instanceof Error ? `${error.name}: ${error.message}` : String(error);
  const line = text.replace(/\s+/g, " ").trim();
  return line.length > 300 ? `${line.slice(0, 300)}…` : line;
}
