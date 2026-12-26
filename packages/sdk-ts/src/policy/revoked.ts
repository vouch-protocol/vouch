/**
 * The agents and grants a server has revoked for itself.
 *
 * `vouch revoke` (from the Python package) writes them to
 * `vouch-revoked.json`, next to the server's policy (or where
 * `checks.revokedList` in the policy says). A guard reads the file again for
 * each call, so a change counts from the next call on.
 *
 * What a usable list is, and what it refuses, is decided in the Rust core
 * (core/vouch-core/src/revoked_list.rs), the same for every SDK. This module
 * finds the file and reads it, by the rules of vouch/policy/_revoked.py.
 */

import * as fs from 'node:fs';
import * as path from 'node:path';

import { core } from '../core';
import { pathAsFound, inFolder, realPath, pathAsWritten } from '../paths';
import { PolicyError, readOwnFile, type Policy } from './index';

/** The list's name when the policy does not say. */
export const DEFAULT_REVOKED_LIST = 'vouch-revoked.json';

/**
 * The lists this process has read, and the policies they were read for. One
 * that is gone afterwards is refused, also when a link now leads to another
 * folder.
 */
const seen = new Set<string>();

/** What the log was last told about a list. */
const told = new Map<string, string | undefined>();

/** The text of each list that was last found good, so it is not checked again. */
const good = new Map<string, string>();

const MOUNTS = '/proc/self/mountinfo';

/**
 * Whether a list (its text) names one of `dids`, however it is written, or one
 * of those that `signed` something, or cannot be used. No list names nobody.
 */
export function listNames(text: string | undefined, dids: string[], ...signed: unknown[]): boolean {
  if (text === undefined) return false;
  const credentials = [...dids.map((did) => ({ issuer: did })), ...signed.filter(Boolean)];
  const answer = JSON.parse(core().grantChainRules(JSON.stringify({ fn: 'revokedMatch', text, credentials }))) as {
    ok?: unknown;
  };
  return answer.ok !== null;
}

/** The revoked list of one policy, read again on every use. */
export class RevokedList {
  private readonly folder = process.cwd();

  /**
   * The names the policy is remembered by, worked out once, however its path
   * is written. One is its path from the root as written, with any `..` kept:
   * it stays the same when a link in it is pointed elsewhere. The other takes
   * a `..` after a link as the system takes it, so two different files never
   * share a name. Neither is opened.
   */
  private readonly knownAs: string[];

  private constructor(
    private readonly policyFile: string | undefined,
    private readonly named: string | undefined,
  ) {
    this.knownAs = policyFile === undefined ? [] : [pathAsWritten(policyFile), pathAsFound(policyFile)];
  }

  /**
   * The list of `policy`: undefined for one that was built in code and names
   * no list, which has no folder to look in.
   */
  static of(policy: Policy): RevokedList | undefined {
    const file = policy.file ?? (policy.source.startsWith('<') ? undefined : pathAsWritten(policy.source));
    const named = policy.checks.revokedList;
    return file === undefined && named === undefined ? undefined : new RevokedList(file, named);
  }

  /**
   * Where the list is. The policy's folder is the one of the file a link
   * leads to, so the command and the server always mean one place.
   */
  get path(): string {
    // When the policy file itself is gone, the folder it was in still counts.
    const folder = this.policyFile === undefined ? this.folder : path.dirname(realPath(this.policyFile));
    const named = this.named ?? DEFAULT_REVOKED_LIST;
    return pathAsFound(path.isAbsolute(named) ? named : inFolder(folder, named));
  }

  /**
   * The list's text, or undefined when there has never been one.
   *
   * @throws PolicyError it is gone, or cannot be read.
   */
  read(): string | undefined {
    const file = this.path;
    const raw = readOwnFile(file, 'revoked list');
    if (raw === undefined) {
      const known = seen.has(file) || this.knownAs.some((name) => seen.has(name));
      if (this.named === undefined && !known && !isLink(file)) return undefined;
      throw new PolicyError(
        `${file}: the revoked list is not there, so every call is refused. Put the file back. In a ` +
          'container, mount the folder it is in, at the same path. If there never was one, start it: vouch revoke --new-list',
      );
    }
    seen.add(file);
    for (const name of this.knownAs) seen.add(name);
    try {
      return new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(raw);
    } catch {
      throw new PolicyError(`${file}: the revoked list is not UTF-8 text`);
    }
  }

  /**
   * {@link read} for a call: `''`, which refuses the call, when the list
   * cannot be read or is damaged. The log says why, once.
   */
  text(): string | undefined {
    const file = this.path;
    let text: string | undefined;
    let problem: string | undefined;
    try {
      text = this.read();
      if (text !== undefined && text !== good.get(file)) {
        this.checked(text);
        good.set(file, text);
      }
    } catch (error) {
      text = '';
      problem = (error as Error).message;
    }
    if (problem !== told.get(file)) {
      told.set(file, problem);
      if (problem !== undefined) console.error(`vouch: ${problem}`);
    }
    return text;
  }

  /** What {@link text} last found wrong with the list. */
  get problem(): string | undefined {
    return told.get(this.path);
  }

  /**
   * How many agents and grants the list names, for a server that starts. The
   * log says when `vouch revoke` would not reach it.
   *
   * @throws PolicyError the list is gone, cannot be read, or is damaged.
   */
  atStart(mounts = MOUNTS): number {
    const alone = this.mountedAlone(mounts);
    if (alone !== undefined) {
      console.error(
        `vouch: ${alone} is mounted by itself, so this server does not see what \`vouch revoke\` changes outside ` +
          'this container. Mount the folder it is in: -v "$PWD:/policy:ro" -e VOUCH_POLICY=/policy/vouch-policy.json',
      );
    }
    const entries = this.entries();
    const other = this.beside();
    if (other !== undefined) {
      const known = new Set(entries.map((entry) => entry.did ?? entry.grant));
      try {
        const missed = other.entries().filter((entry) => !known.has(entry.did ?? entry.grant)).length;
        if (missed > 0) {
          console.error(
            `vouch: ${other.path} stops ${missed === 1 ? 'one agent or grant' : `${missed} agents or grants`} that ` +
              `this server lets in, because the policy names another list (${this.path}). To stop them here too: ` +
              'vouch revoke --new-list. To let one in for good: vouch revoke --undo DID',
          );
        }
      } catch (error) {
        console.error(`vouch: the policy names another list, but: ${(error as Error).message}`);
      }
    }
    return entries.length;
  }

  private entries(): Array<{ did?: string; grant?: string }> {
    const text = this.read();
    return text === undefined ? [] : this.checked(text);
  }

  private checked(text: string): Array<{ did?: string; grant?: string }> {
    const answer = JSON.parse(core().grantChainRules(JSON.stringify({ fn: 'readRevokedList', text }))) as {
      ok?: Array<{ did?: string; grant?: string }>;
      error?: string;
    };
    if (answer.error !== undefined) throw new PolicyError(`${this.path}: the revoked list cannot be used: ${answer.error}`);
    return answer.ok!;
  }

  /**
   * The list next to the policy, when there is one and the policy names
   * another, which is then the only one that counts.
   */
  private beside(): RevokedList | undefined {
    if (this.named === undefined || this.policyFile === undefined) return undefined;
    const other = new RevokedList(this.policyFile, undefined);
    return !fs.existsSync(other.path) || realPath(other.path) === realPath(this.path) ? undefined : other;
  }

  /**
   * The policy or its list when a container has only that file and not its
   * folder. A new version of such a file never arrives.
   */
  private mountedAlone(mounts: string): string | undefined {
    let text: string;
    try {
      text = fs.readFileSync(mounts, 'utf8');
    } catch {
      return undefined; // not Linux
    }
    const mounted = new Set(
      text.split('\n').map((line) =>
        (line.split(' ')[4] ?? '').replace(/\\([0-7]{3})/g, (_, code: string) => String.fromCharCode(parseInt(code, 8))),
      ),
    );
    const beside = this.named === undefined || !path.isAbsolute(this.named);
    const files = beside && this.policyFile !== undefined ? [this.policyFile, this.path] : [this.path];
    return files.map(realPath).find((file) => mounted.has(file));
  }
}

/** A link that leads nowhere: there is a name for the list, and no list. */
function isLink(file: string): boolean {
  try {
    fs.lstatSync(file);
    return true;
  } catch {
    return false;
  }
}
