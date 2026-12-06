// The middleware's decision records (src/middleware.mjs, one "dnsid.authorization" log line per decision), read
// back from the deployment's runtime logs (`vercel logs --json`) and tied to the live cases' requests by the
// platform's request id (the x-vercel-id response header). The CLI's JSON line layout isn't relied on: the record is
// found in whichever string field carries it.

const FIELDS = ["decision", "code", "reason", "sdkCode", "route", "signer", "governanceId", "loggedState", "completenessMode", "freshnessTime", "freshnessAgeMs", "elapsedMs", "node"];

// The fields src/authorize.mjs and src/middleware.mjs give each kind of decision; a record of that kind must have
// every field of one of its shapes. A refusal thrown by signature or identity verification (classifyVerificationError)
// has the SDK's code and no signer yet; one decided after it has the signer and its governance; an ALLOW also its
// evidence. Only ROUTE_NOT_ALLOWED, decided before anything is read, has no route.
const R = ["route", "reason"], SIGNED = [...R, "signer", "governanceId"];
const SHAPES = {
  ALLOW: [["route", "signer", "governanceId", "loggedState", "freshnessTime", "freshnessAgeMs", "completenessMode"]],
  ROUTE_NOT_ALLOWED: [[]],
  REQUEST_UNSUPPORTED: [R], TIMEOUT: [R], INTERNAL: [R], SIGNATURE_INVALID: [R],
  IDENTITY_UNVERIFIED: [[...R, "sdkCode"], [...R, "signer"]],
  GOVERNANCE_REJECTED: [[...R, "sdkCode", "governanceId"], SIGNED],
  NOT_ACTIVE: [[...R, "sdkCode"], [...SIGNED, "loggedState"]],
  LIFECYCLE_UNVERIFIED: [SIGNED], EVIDENCE_STALE: [SIGNED]
};

/**
 * What makes a record no evidence of the answer it is tied to: a decision or code other than that answer's, or a
 * field its kind carries that is missing, empty or null. Returns [] when the record is complete.
 */
export function recordProblems(record, response) {
  const allow = response.layer === "demo-bank";
  const shapes = SHAPES[allow ? "ALLOW" : record.code];
  if (!shapes) return [`decision ${record.decision}`, `code ${record.code}`];
  const gaps = shapes.map(shape => shape.filter(field => record[field] === undefined || record[field] === null || record[field] === ""));
  const problems = [...gaps.reduce((a, b) => (b.length < a.length ? b : a))];
  if (record.decision !== (allow ? "ALLOW" : "DENY")) problems.unshift(`decision ${record.decision}`);
  if (allow && record.loggedState != null && record.loggedState !== "ACTIVE") problems.push(`loggedState ${record.loggedState}`);
  if (record.freshnessTime != null && !Number.isFinite(Date.parse(record.freshnessTime))) problems.push(`freshnessTime ${record.freshnessTime}`);
  if (record.freshnessAgeMs != null && !(Number.isFinite(record.freshnessAgeMs) && record.freshnessAgeMs >= 0)) problems.push(`freshnessAgeMs ${record.freshnessAgeMs}`);
  if (!allow && response.reason !== undefined && record.code !== response.reason) problems.push(`code ${record.code}, answer ${response.reason}`);
  return problems;
}

// The cause each request of a live case must show in its decision record (scripts/test-live.mjs), by position: the
// other identity's key mismatch and the invented name's missing record; the HEAD answer has no body to read its
// reason from, so its record must show it.
export const CAUSES = {
  "deny-other-identity": [{ code: "IDENTITY_UNVERIFIED", sdkCode: "KeyNotFound" }, { code: "IDENTITY_UNVERIFIED", sdkCode: "RecordNotFound" }],
  "deny-tampered": [, , { code: "SIGNATURE_INVALID" }]
};

function strings(value, out = []) {
  if (typeof value === "string") out.push(value);
  else if (value && typeof value === "object") for (const child of Object.values(value)) strings(child, out);
  return out;
}

/** The decision records in `vercel logs --json` output: [{ requestId, decision, code, sdkCode, … }] (`all`: every field). */
export function decisionRecords(text, { all = false } = {}) {
  const records = [];
  for (const line of text.split("\n")) {
    let entry;
    try { entry = JSON.parse(line); } catch { continue; }
    for (const value of strings(entry)) {
      const start = value.indexOf('{"event":"dnsid.authorization"');
      if (start === -1) continue;
      let record;
      try { record = JSON.parse(value.slice(start, value.lastIndexOf("}") + 1)); } catch { continue; }
      const requestId = record.requestId ?? entry.requestId ?? entry.request_id;
      records.push({ requestId, ...Object.fromEntries(Object.entries(record).filter(([f]) => all || FIELDS.includes(f))) });
      break;
    }
  }
  return records;
}

/**
 * The ALLOW records of `signer` in `vercel logs --json` output, against `revokedAt` (when it was revoked): how many
 * came before it, how many at or after it, and how many carry no time to judge (the log entry's timestamp).
 */
export function allowsBefore(text, signer, revokedAt) {
  const counts = { before: 0, after: 0, untimed: 0 }, limit = new Date(revokedAt).getTime();
  for (const line of text.split("\n")) {
    const record = decisionRecords(line)[0];
    if (record?.decision !== "ALLOW" || record.signer !== signer) continue;
    const entry = JSON.parse(line), at = new Date(entry.data?.timestamp ?? entry.timestamp ?? NaN).getTime();
    counts[!Number.isFinite(at) || !Number.isFinite(limit) ? "untimed" : at < limit ? "before" : "after"]++;
  }
  return counts;
}

// The request's own id is the last "::" segment of an x-vercel-id; the segments before it name the regions that
// handled the request. The middleware logs the id as it received it (<region>::<id>) and answers a refusal with the
// same; a request it lets through is answered by the function with that function's region added
// (<region>::<region>::<id>), so the two whole ids differ and neither ends with the other (seen on Vercel, 2026-11-19).
const ownId = id => String(id).split("::").at(-1);

/** The records for one request: its x-vercel-id and a record's request id match when the request's own id, their last segment, is the same. */
export function recordsFor(records, requestIds) {
  const ids = requestIds.filter(Boolean).map(ownId).filter(Boolean);
  return records.filter(r => r.requestId && ids.includes(ownId(r.requestId)));
}

// A request the middleware decided: its own refusal, or Demo Bank's answer (which only a passed request reaches).
const decided = r => r?.layer === "middleware" || r?.layer === "demo-bank";

/**
 * Ties each case's responses to their decision records, and returns the report's evidence item for the records,
 * kept apart from the security cases: it fails when a request the middleware decided has no record, or one without
 * the fields that make it evidence (recordProblems). `causes` maps a
 * case id to the { code, sdkCode } each of its requests must show; a record with another cause fails that case.
 */
export function judgeDecisions(cases, responsesByCase, records, causes = {}, note = "read") {
  let wanted = 0;
  const missing = [], incomplete = [];
  for (const c of cases) {
    const responses = responsesByCase.get(c.id) ?? [];
    const decidedOnes = responses.flatMap(r => [r, r.next]).filter(decided);
    const pairs = decidedOnes.map(r => [r, recordsFor(records, [r.headers?.["x-vercel-id"]])[0]]).filter(([, found]) => found);
    const found = pairs.map(([, record]) => record);
    wanted += decidedOnes.length;
    pairs.forEach(([r, record], i) => {
      const problems = recordProblems(record, r);
      if (problems.length) incomplete.push(`${c.id} record ${i + 1} (${problems.join(", ")})`);
    });
    if (found.length < decidedOnes.length) missing.push(`${c.id} (${decidedOnes.length - found.length} of ${decidedOnes.length})`);
    c.decisions = found.map(({ requestId, ...rest }) => rest);
    c.decision_records = `${found.length} of ${decidedOnes.length} decided requests`;
    const wrong = (causes[c.id] ?? []).flatMap((want, i) => {
      const got = responses[i] && recordsFor(records, [responses[i].headers?.["x-vercel-id"]])[0];
      return got && Object.entries(want).some(([field, value]) => got[field] !== value) ? [`request ${i + 1}: ${got.code} (${got.sdkCode}), expected ${want.code}${want.sdkCode ? ` (${want.sdkCode})` : ""}`] : [];
    });
    if (wrong.length) Object.assign(c, { pass: false, detail: `${c.detail}; decision record shows another cause: ${wrong.join(", ")}` });
  }
  return {
    id: "decision-records",
    kind: "evidence",
    pass: missing.length === 0 && incomplete.length === 0,
    detail: missing.length === 0 && incomplete.length === 0
      ? `every one of the ${wanted} requests the middleware decided has a complete decision record`
      : [missing.length ? `no decision record for: ${missing.join(", ")} (logs ${note})` : "",
        incomplete.length ? `incomplete record for: ${incomplete.join("; ")}` : ""].filter(Boolean).join("; ")
  };
}
