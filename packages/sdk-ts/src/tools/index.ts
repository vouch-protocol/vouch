/**
 * Signed tools, checks for a set of tools, and the key scan.
 *
 * Every function takes the request's members as an object, with the same names
 * in every Vouch Protocol SDK.
 */

import { ruleCall } from "../core";
import { rulesRequest, type Members } from "../rules-request";

export type ToolAnswer = Record<string, any>;

function run(fn: string, members: Members, needsNow: boolean): ToolAnswer {
  return ruleCall("toolRules", rulesRequest(fn, members, needsNow));
}

/** Sign a tool's name, description and input schema (`seedB64`, `did`, `tool` as JSON text). */
export const signTool = (members: Members) => run("toolSign", members, true);
/** Whether to call a tool (`tool`, `publishers`, and as you like `requireSigned`, `approved`). */
export const checkTool = (members: Members) => run("toolCheck", members, false);
/** Check a tool a person is approving. When allowed, keep its `digest` under its `name`. */
export const approveTool = (members: Members) =>
  run("toolCheck", { ...members, approve: true }, false);
/** The digest of the parts of a tool that are signed (`tool`). */
export const toolDigest = (members: Members) =>
  run("toolDigest", members, false);
/**
 * Whether a set of tools can read private data, take in strange text and send
 * things out (`capabilities`, or a `credential`).
 */
export const analyzeTrifecta = (members: Members) =>
  run("trifecta", members, false);
/** Find private keys in a text. The answer never holds a letter of a key. */
export const scanText = (text: string) => run("scanText", { text }, false);
