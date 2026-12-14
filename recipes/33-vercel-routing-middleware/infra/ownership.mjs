// Which Vercel project and deployments are ours to delete. Shared by deploy and teardown.
//
// A project id comes only from our own create answer, or the lookup rule
// below. Before anything is deleted the project is read back, and its id,
// name, team and the marker only this deploy wrote must match the record; a
// deployment must belong to that project. A project that existed before the
// deploy started, or whose name we were refused (409), is never ours. A
// mismatch deletes nothing and keeps the record. This proves what Vercel
// answers about that id at that moment, and nothing about who else can change
// the project.

/** What a create answer (POST /v11/projects) settles. */
export function createOutcome({ status, body }) {
  if (status === 200 && typeof body?.id === "string") return { kind: "created", id: body.id };
  if (status === 409) return { kind: "taken" };
  return { kind: "ambiguous" };
}

/**
 * After an ambiguous create (a timeout, a dropped connection, a 5xx), or a
 * teardown with no recorded id: the name is looked up (GET /v9/projects/<name>).
 * Not found means nothing was made. Ours only when it was created at or after
 * startedAt (Vercel's own clock, from the Date of an answer read before the
 * name was found free) and carries the random marker our create set as its
 * Development Command (`devCommand`), read back: anything else is not ours.
 */
export function lookupOutcome({ status, body }, startedAt, marker) {
  if (status === 404) return { kind: "none" };
  if (status !== 200 || typeof body?.id !== "string" || !Number.isFinite(body?.createdAt)) return { kind: "unknown" };
  const ours = body.createdAt >= Date.parse(startedAt) && typeof marker === "string" && marker.length >= 32 && body.devCommand === ownerCommand(marker);
  return ours ? { kind: "ours", id: body.id } : { kind: "not-ours", id: body.id };
}

/** The Development Command a create sets: used only by `vercel dev`, never by a deployment's build. */
export const ownerCommand = marker => `echo dnsid-deploy-owner-${marker}`;

/**
 * Before a delete: what about the project Vercel returns for the recorded id (GET /v9/projects/<id>) doesn't match
 * the record (its id, name, team and owner marker), or undefined when all four do.
 */
export function projectProblem({ status, body }, state) {
  if (status !== 200 || !body) return `reading it answered ${status || "nothing"}`;
  const marker = typeof state.owner_marker === "string" && state.owner_marker.length >= 32 ? ownerCommand(state.owner_marker) : undefined;
  const wrong = [["id", body.id, state.project_id], ["name", body.name, state.name], ["team", body.accountId, state.team_id]]
    .filter(([, got, want]) => got !== want).map(([field, got, want]) => `${field} ${got ?? "missing"} (recorded ${want})`);
  if (!marker || body.devCommand !== marker) wrong.push(`owner marker ${marker ? "missing or changed" : "not recorded"}`);
  return wrong.length ? `it doesn't match the record: ${wrong.join(", ")}` : undefined;
}

/** Before a deployment is deleted (GET /v13/deployments/<id>): why it isn't the recorded project's, or undefined (a 404 is gone). */
export function deploymentProblem({ status, body }, state) {
  if (status === 404) return undefined;
  if (status !== 200 || !body) return `reading it answered ${status || "nothing"}`;
  return body.projectId === state.project_id ? undefined : `it belongs to project ${body.projectId ?? "unknown"}, not ${state.project_id}`;
}
