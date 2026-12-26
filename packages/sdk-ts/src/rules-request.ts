/**
 * The request a media, transport or tool rule of the core takes: your members,
 * the rule's name, and `now` when the rule reads the time and you gave none.
 */
export type Members = Record<string, unknown>;

export function rulesRequest(
  fn: string,
  members: Members,
  needsNow: boolean,
  defaults: Members = {},
): Members {
  if (
    typeof members !== "object" ||
    members === null ||
    Array.isArray(members)
  ) {
    throw new Error("the members must be a JSON object");
  }
  const request: Members = { ...defaults, ...members, fn };
  if (needsNow && request.now === undefined) {
    request.now = new Date().toISOString().replace(/\.\d+Z$/, "Z");
  }
  return request;
}
