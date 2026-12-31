/**
 * Audit by default (new in SDK 6.0.0): a guard writes one entry for each
 * decision, allowed or refused, before its answer goes back.
 *
 * The trail is `vouch-audit.jsonl` next to the policy file, the same place as
 * the revoked list. With no policy file it is in the current folder. The
 * policy's `"audit"` changes it, and the guard's `audit` option wins over the
 * policy. The Rust core says where the trail is and what each entry holds
 * (`guardAudit`, rules `place` and `entry`), so every language writes the same
 * bytes. This module does the file work, with `AuditTrail`: the same
 * `<trail>.lock` as every other writer, so programs in any language share one
 * file.
 *
 * An entry never holds a call's arguments, a request body or a secret.
 */

import * as nodePath from 'node:path';

import { AuditTrail } from '../accountability';
import { core, coreJson, coreMessage } from '../core';
import { nodeBuiltin } from '../node-builtin';
import { PolicyError, policyText, type Policy } from '../policy';
import { pathAsWritten } from '../paths';

/** The guard's `audit` option, as an object: a file, and whether an entry is required. */
export interface AuditOptions {
  /** The trail file. A path that is not whole is read from the policy file's folder (or the current folder). */
  file?: string;
  /** Refuse a call whose entry could not be written (`audit not written`). */
  required?: boolean;
}

/**
 * Where a guard records each decision, set in code: `false` records nothing,
 * `true` records in the default place, a path records in that file, and
 * `{ file?, required? }` also says whether an entry is required.
 */
export type AuditSetting = boolean | string | AuditOptions;

/** The refusal when the policy requires an entry and it could not be written. */
export const REASON_AUDIT_NOT_WRITTEN = 'audit not written';

/** What a guard keeps about its trail. */
export interface Recording {
  path: string;
  required: boolean;
  policyId: string;
  /** False when the default place could not be written at start: nothing is written then. */
  on: boolean;
  /** The words for a failed write, with `{reason}` where the reason goes. */
  cannotWrite: string;
}

/** What this process knows about each trail: one writer, and whether the last write failed. */
interface Known {
  trail?: AuditTrail;
  failing: boolean;
}

/** One writer per trail file in this process, shared by every guard. */
const TRAILS = new Map<string, Known>();
/** What this process has said about each trail, once each. */
const SAID = new Set<string>();

function known(path: string): Known {
  let found = TRAILS.get(path);
  if (!found) {
    found = { failing: false };
    TRAILS.set(path, found);
  }
  return found;
}

/** True the first time this process says `what` about `path`. */
function firstTime(path: string, what: string): boolean {
  const key = `${what}\n${path}`;
  if (SAID.has(key)) return false;
  SAID.add(key);
  return true;
}

type Fs = any;

/**
 * The file system and the current folder, or undefined where there is no
 * file system (a browser, an edge runtime). The folder is null when it cannot
 * be known (it was deleted, say).
 */
function files(): { fs: Fs; cwd: string | null } | undefined {
  const fs = nodeBuiltin('node:fs');
  const proc = globalThis.process as { cwd?: () => string } | undefined;
  if (!fs || typeof fs.openSync !== 'function' || typeof fs.mkdirSync !== 'function') return undefined;
  if (typeof proc?.cwd !== 'function') return undefined;
  try {
    return { fs, cwd: proc.cwd() };
  } catch {
    return { fs, cwd: null };
  }
}

/** The `audit` option as the core reads it. */
function givenSetting(given: AuditSetting | undefined): unknown {
  if (given === undefined || given === null) return null;
  if (typeof given === 'boolean' || typeof given === 'string') return given;
  if (typeof given === 'object' && !Array.isArray(given)) {
    const out: Record<string, unknown> = {};
    for (const [key, value] of Object.entries(given)) if (value !== undefined) out[key] = value;
    return out;
  }
  throw new PolicyError("audit takes false, a file's path, or { file, required }");
}

/** Why a file cannot be written, in a few words. */
function why(error: unknown): string {
  const code = (error as { code?: unknown } | null)?.code;
  if (code === 'EACCES' || code === 'EPERM') return 'permission denied';
  if (code === 'ENOENT') return 'the folder is not there';
  if (code === 'EROFS') return 'the disk is read-only';
  if (code === 'ENOSPC') return 'the disk is full';
  if (code === 'ELOOP') return 'the path is a link';
  // eslint-disable-next-line no-control-regex
  const text = coreMessage(error).replace(/[\u0000-\u001f\u007f]/g, ' ');
  return text.length <= 300 ? text : `${text.slice(0, 297)}...`;
}

/**
 * Open the trail for this process: make the folder (owner only) and an empty
 * file when they are not there, check every line, and check that this user
 * can write it. A link or anything else already at the path is left alone:
 * the writer refuses it.
 */
function openTrail(fs: Fs, file: string): AuditTrail {
  const folder = nodePath.dirname(file);
  let isFolder = false;
  try {
    isFolder = fs.statSync(folder).isDirectory();
  } catch {
    isFolder = false;
  }
  if (!isFolder) fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
  // A folder others may write to lets them swap the trail for a file of their
  // own between two writes: refused, as the core does, unless only a file's
  // owner may remove or rename it there (the sticky bit, as on /tmp). Checked
  // before the file is made, so a refused folder gets nothing.
  if (process.platform !== 'win32') {
    const mode = fs.statSync(folder).mode;
    if (mode & 0o002 && !(mode & 0o1000)) throw new Error('other users can write to its folder');
  }
  try {
    fs.closeSync(fs.openSync(file, 'wx', 0o600));
  } catch (error) {
    if ((error as { code?: unknown }).code !== 'EEXIST') throw error;
  }
  const trail = new AuditTrail(file);
  // Opening reads. Writing is checked on its own: a read-only disk, or a file
  // this user may only read, opens fine.
  const c = fs.constants;
  const fd = fs.openSync(file, c.O_WRONLY | c.O_APPEND | (c.O_NOFOLLOW ?? 0));
  try {
    const stat = fs.fstatSync(fd);
    if (!stat.isFile() || stat.nlink !== 1) throw new Error(`${file} is not a plain file of its own`);
    if (process.platform !== 'win32') {
      const uid = typeof process.geteuid === 'function' ? process.geteuid() : undefined;
      if (uid !== undefined && stat.uid !== uid) throw new Error(`${file} is owned by another user`);
      if (stat.mode & 0o022) throw new Error(`${file} can be written by other users (chmod go-w)`);
    }
  } finally {
    fs.closeSync(fd);
  }
  return trail;
}

/** The policy's file, the same one its revoked list is next to; undefined for rules written in code. */
function policyFile(policy: Policy): string | undefined {
  if (policy.file !== undefined) return policy.file;
  return policy.source.startsWith('<') ? undefined : pathAsWritten(policy.source);
}

interface Place {
  policyId: string | null;
  path: string | null;
  required: boolean;
  named: boolean;
  info: string | null;
  cannotWrite: string | null;
}

/** The core's `place`. A policy the core cannot read gives way to its short form. */
function place(policy: Policy, file: string | undefined, folder: string | null, given: unknown): Place {
  const ask = (text: string): Place =>
    coreJson<Place>(core().guardAudit, { fn: 'place', policy: text, policyFile: file ?? null, folder, given });
  try {
    return ask(policyText(policy));
  } catch (error) {
    const message = coreMessage(error);
    if (!message.includes('the policy cannot be read')) throw new PolicyError(message);
  }
  try {
    return ask(policyText({ ...policy } as Policy));
  } catch (error) {
    throw new PolicyError(coreMessage(error));
  }
}

/**
 * Where the guard records, checked once at its start. Undefined when
 * recording is off.
 *
 * @throws PolicyError the setting cannot be used, or a file named on purpose
 *   cannot be written.
 */
export function startRecording(policy: Policy, given: AuditSetting | undefined): Recording | undefined {
  const setting = givenSetting(given);
  const here = files();
  if (here === undefined) {
    // No files here: recording is off, unless a file or an entry was asked for.
    if (setting === false) return undefined;
    const asked = place(policy, policyFile(policy), '/', setting);
    if (asked.path !== null && (asked.named || asked.required)) {
      throw new PolicyError('the audit trail needs Node: it writes a file. Turn it off here with audit: false');
    }
    return undefined;
  }
  const asked = place(policy, policyFile(policy), here.cwd, setting);
  if (asked.path === null) return undefined;
  const path = asked.path;
  const recording: Recording = {
    path,
    required: asked.required === true,
    policyId: asked.policyId ?? '',
    on: true,
    cannotWrite: asked.cannotWrite ?? '',
  };
  const state = known(path);
  if (state.trail === undefined) {
    try {
      state.trail = openTrail(here.fs, path);
    } catch (error) {
      const text = cannotWrite(recording, why(error));
      if (asked.named) throw new PolicyError(text);
      state.failing = true;
      if (firstTime(path, 'warning')) warn(text);
      return { ...recording, on: false };
    }
  }
  state.failing = false;
  if (firstTime(path, 'info') && asked.info) info(asked.info);
  return recording;
}

function cannotWrite(recording: Recording, reason: string): string {
  const words = recording.cannotWrite;
  const at = words.lastIndexOf('{reason}');
  if (at < 0) return `Vouch Protocol cannot record decisions in ${recording.path} (${reason}).`;
  return `${words.slice(0, at)}${reason}${words.slice(at + '{reason}'.length)}`;
}

// Never to standard output: a stdio MCP server speaks its protocol there.
const info = (text: string): void => console.error(text);
const warn = (text: string): void => console.warn(text);

/** A decision, as the trail reads it. */
export interface Decided {
  allowed: boolean;
  reason?: string;
  code?: string;
  issuer?: string;
  ruleId?: string;
  passport?: Record<string, unknown>;
}

/** A call, as the trail reads it. */
export interface Called {
  action: string;
  resource: string;
  logResource?: string;
  logArgs?: string;
}

const text = (value: unknown): string | null => (typeof value === 'string' && value !== '' ? value : null);

/** The protocol time of `now`, to the second. */
function protocolTime(now: Date): string {
  return now.toISOString().replace(/\.\d+Z$/, 'Z');
}

/**
 * Whether an entry could be written to the trail now: its file opens for
 * appending (made, empty, when it is not there yet). A guard asks this before
 * it takes a slot of a job card or uses an owner's yes, when the policy
 * requires an entry, so a call refused for want of one takes nothing. It
 * never throws.
 */
export function ready(recording: Recording): boolean {
  try {
    const here = files();
    if (here === undefined) return false;
    const { fs } = here;
    const folder = nodePath.dirname(recording.path);
    if (!fs.existsSync(folder)) fs.mkdirSync(folder, { recursive: true, mode: 0o700 });
    try {
      fs.closeSync(fs.openSync(recording.path, 'wx', 0o600));
    } catch (error) {
      if ((error as { code?: unknown }).code !== 'EEXIST') throw error;
    }
    const c = fs.constants;
    fs.closeSync(fs.openSync(recording.path, c.O_WRONLY | c.O_APPEND | (c.O_NOFOLLOW ?? 0)));
    return true;
  } catch {
    return false;
  }
}

/**
 * Write the entry for one decision. True when it was written. It never
 * throws: a clock, the core or a file that fails is an entry not written, and
 * is said once, until a write works again.
 */
export function record(recording: Recording, decision: Decided, call: Called, now: () => Date): boolean {
  const state = known(recording.path);
  try {
    // What the call acts on, as the log shows it. An adapter that has the
    // arguments says what may be shown in logResource: never the arguments.
    const shown: Record<string, unknown> =
      call.logArgs !== undefined || call.logResource !== undefined
        ? { action: text(call.action), logResource: text(call.logResource) }
        : { action: text(call.action), resource: text(call.resource) };
    const passport = decision.passport;
    const seen =
      passport && typeof passport === 'object'
        ? Object.fromEntries(
            [
              ['issuer', text(passport.issuer)],
              ['credentialId', text(passport.credentialId)],
              ['keyNamedBy', text(passport.keyNamedBy)],
            ].filter(([, value]) => value !== null),
          )
        : null;
    const { entry } = coreJson<{ entry: Record<string, unknown> }>(core().guardAudit, {
      fn: 'entry',
      now: protocolTime(now()),
      policyId: recording.policyId,
      call: shown,
      decision: {
        allowed: decision.allowed === true,
        reason: text(decision.reason),
        code: text(decision.code),
        issuer: text(decision.issuer),
        ruleId: text(decision.ruleId),
        passport: seen,
      },
    });
    if (state.trail === undefined) {
      const here = files();
      if (here === undefined) throw new Error('there are no files here');
      state.trail = openTrail(here.fs, recording.path);
    }
    // Each entry is synced to disk only when the trail is required: waiting
    // for the disk on every decision is slow, and the system writes it soon.
    state.trail['appendWith'](entry as unknown as Parameters<AuditTrail['append']>[0], recording.required);
    state.failing = false;
    return true;
  } catch (error) {
    // The next write opens the file again and reads it.
    state.trail = undefined;
    if (!state.failing) warn(cannotWrite(recording, why(error)));
    state.failing = true;
    return false;
  }
}
