// Durable Object holding the test registry's state. Two kinds of instance:
//
//   live:<Monday>  one per week: which indexes of that week's live list are
//                  handed out, which are revoked, the hash of each revoke
//                  token, the signed list and who signed it, and how many
//                  credentials were minted this week and this hour. Deleted
//                  16 days after Monday.
//   rate:<hmac>    one per client (an IPv4 address or an IPv6 /64): how many
//                  requests of each kind it made this hour. The name is an
//                  HMAC of the client keyed from the Worker secret, the object
//                  stores two counts and an hour number, and it is deleted
//                  once its hour is over.
//
// Every operation runs inside blockConcurrencyWhile, so counting a request,
// allocating an index, checking a token and setting a bit are atomic. Only the
// Worker talks to it (a Durable Object has no public address), with a JSON body
// { op, ... } and the time in nowMs. Tokens arrive already hashed: the object
// never sees one.
import * as lib from "./lib.js";

let loadCore = null;

/** The Worker (or a test) says how to load the canonical core. */
export function configureCore(loader) {
  loadCore = loader;
}

function reply(body, status = 200) {
  return new Response(JSON.stringify(body), { status, headers: { "content-type": "application/json" } });
}

export class RevocationRegistry {
  constructor(state, env) {
    this.state = state;
    this.env = env;
    // The week's signed list, once it has been signed here or has passed the
    // core's check after it was read from storage.
    this.memo = null;
  }

  async fetch(request) {
    let msg;
    try {
      msg = await request.json();
    } catch {
      return reply({ error: "bad_request" }, 400);
    }
    if (!lib.isObject(msg) || typeof msg.op !== "string" || !Number.isFinite(msg.nowMs)) {
      return reply({ error: "bad_request" }, 400);
    }
    const out = await this.state.blockConcurrencyWhile(async () => {
      try {
        return await this.dispatch(msg);
      } catch (err) {
        // Nothing is stored before every check has passed, so a failure here
        // leaves the state as it was.
        console.error("registry operation failed", msg.op, err && err.name);
        return { error: "internal" };
      }
    });
    return reply(out, out.error === "internal" ? 500 : 200);
  }

  async alarm() {
    await this.state.blockConcurrencyWhile(() => this.sweep(Date.now()));
  }

  /**
   * A week's state outlives every credential on its list, then goes. A rate
   * object goes once its hour is over (and waits for the next hour's end if
   * it counted a request in the meantime).
   */
  async sweep(nowMs) {
    const s = this.state.storage;
    const rate = await s.get("rate");
    if (lib.isObject(rate) && (await s.get("monday")) === undefined && rate.hour >= Math.floor(nowMs / lib.HOUR)) {
      await s.setAlarm((rate.hour + 1) * lib.HOUR + lib.MINUTE);
      return;
    }
    this.memo = null;
    await s.deleteAll();
  }

  async context() {
    if (!loadCore) throw new Error("core loader not configured");
    const core = await loadCore();
    const cfg = lib.configFrom(this.env);
    const keys = await lib.deriveKeys(core, this.env.REVOCATION_SEED_B64);
    return { core, cfg, keys, signer: lib.signerOf(cfg, keys) };
  }

  dispatch(msg) {
    switch (msg.op) {
      case "rate":
        return this.rate(msg);
      case "live-list":
        return this.liveList(msg);
      case "mint":
        return this.mint(msg);
      case "revoke-credential":
        return this.revokeCredential(msg);
      default:
        return Promise.resolve({ error: "bad_request" });
    }
  }

  // -- per-client rate limits -------------------------------------------------

  /** Count one request of `kind` this hour, or refuse it once the client's limit is reached. */
  async rate({ kind, nowMs }) {
    if (typeof kind !== "string" || !Object.prototype.hasOwnProperty.call(lib.LIMITS, kind)) {
      return { error: "bad_request" };
    }
    const s = this.state.storage;
    if ((await s.get("monday")) !== undefined) return { error: "bad_request" };
    const stored = await s.get("rate");
    const last = lib.isObject(stored) && Number.isInteger(stored.hour) ? stored : null;
    // Never step back to an earlier hour, whatever clock the caller has.
    const hour = Math.max(Math.floor(nowMs / lib.HOUR), last ? last.hour : 0);
    const counts = last && last.hour === hour && lib.isObject(last.counts) ? last.counts : {};
    const used = Number.isInteger(counts[kind]) ? counts[kind] : 0;
    if (used >= lib.LIMITS[kind]) return { allowed: false, retryAfterMs: (hour + 1) * lib.HOUR - nowMs };
    await s.put("rate", { hour, counts: { ...counts, [kind]: used + 1 } });
    const sweepAt = (hour + 1) * lib.HOUR + lib.MINUTE;
    if ((await s.getAlarm()) !== sweepAt) await s.setAlarm(sweepAt);
    return { allowed: true };
  }

  // -- live weekly lists ----------------------------------------------------

  async weekOf(monday) {
    if (typeof monday !== "string" || !/^\d{4}-\d{2}-\d{2}$/.test(monday)) throw new Error("no week named");
    const s = this.state.storage;
    const stored = await s.get("monday");
    if (stored === undefined) {
      if ((await s.get("rate")) !== undefined) throw new Error("this object counts requests");
      await s.put("monday", monday);
    } else if (stored !== monday) {
      throw new Error("this object belongs to another week");
    }
    if ((await s.getAlarm()) === null) {
      await s.setAlarm(Date.parse(`${monday}T00:00:00Z`) + lib.WEEK_KEEP_DAYS * lib.DAY);
    }
  }

  /**
   * The week's signed list for the current key. A list in memory or in
   * storage is reused while it is under 12 hours old, inside its window and
   * signed by the current key; one read from storage must also pass the
   * core's check first. Otherwise the list is signed again from the stored
   * bits. So after the secret is rotated the next request gets a list signed
   * with the new key.
   */
  async currentList(monday, nowMs, { core, cfg, keys, signer }) {
    const usable = (rec) =>
      lib.isObject(rec) &&
      lib.sameSigner(rec.signer, signer) &&
      nowMs >= rec.signedAtMs &&
      nowMs - rec.signedAtMs < lib.LIVE_RESIGN_HOURS * lib.HOUR &&
      nowMs < rec.validUntilMs;
    if (usable(this.memo)) return this.memo.list;
    const s = this.state.storage;
    const stored = await s.get("signed");
    if (usable(stored) && lib.servable(core, cfg, keys.issuer.public_b64, stored.list, nowMs)) {
      this.memo = stored;
      return stored.list;
    }
    const bits = (await s.get("bits")) || lib.newBits();
    const list = await lib.liveStatusList(core, cfg, keys, monday, bits, nowMs);
    const rec = { list, signer, signedAtMs: nowMs, validUntilMs: Date.parse(list.validUntil) };
    await s.put("signed", rec);
    this.memo = rec;
    return list;
  }

  async liveList({ monday, nowMs, signer }) {
    await this.weekOf(monday);
    const ctx = await this.context();
    // The Worker and this object must hold the same key (they may not for a
    // moment while a new secret rolls out).
    if (!lib.sameSigner(signer, ctx.signer)) return { error: "key_changed" };
    return { list: await this.currentList(monday, nowMs, ctx) };
  }

  /**
   * Hand out a fresh index with a signed credential that names it. The list,
   * the credential and both checks are done before anything is stored, so a
   * mint that fails (or is refused) hands out no index and counts nothing.
   */
  async mint({ monday, nowMs, tokenHash, signer }) {
    if (typeof tokenHash !== "string" || !/^[0-9a-f]{64}$/.test(tokenHash)) return { error: "bad_request" };
    await this.weekOf(monday);
    const ctx = await this.context();
    if (!lib.sameSigner(signer, ctx.signer)) return { error: "key_changed" };
    const s = this.state.storage;
    const count = (await s.get("count")) || 0;
    if (count >= lib.WEEKLY_MINT_CAP) return { error: "full" };
    const hour = Math.floor(nowMs / lib.HOUR);
    const hourly = await s.get("hourly");
    const thisHour = lib.isObject(hourly) && hourly.hour === hour ? hourly.count : 0;
    if (thisHour >= lib.HOURLY_MINT_BUDGET) return { error: "busy", retryAfterMs: (hour + 1) * lib.HOUR - nowMs };
    const allocated = (await s.get("allocated")) || lib.newBits();
    const index = lib.pickFreeIndex(allocated);
    if (index < 0) return { error: "full" };

    // A new index is clear on the list, so the current list stands for it.
    const list = await this.currentList(monday, nowMs, ctx);
    const credential = lib.liveCredential(ctx.core, ctx.cfg, ctx.keys, { id: crypto.randomUUID(), monday, index, nowMs });
    lib.checkMinted(ctx.core, ctx.keys, credential, list, nowMs);

    lib.setBit(allocated, index);
    await s.put({ allocated, count: count + 1, hourly: { hour, count: thisHour + 1 }, [`token:${index}`]: tokenHash });
    return { index, credential, list };
  }

  /** Set the bit of a minted index when its token matches, and sign the list again. */
  async revokeCredential({ monday, index, tokenHash, nowMs, signer }) {
    if (!Number.isInteger(index) || index < 0 || index >= lib.STATUS_LIST_BITS) return { error: "bad_request" };
    await this.weekOf(monday);
    const s = this.state.storage;
    const stored = await s.get(`token:${index}`);
    if (!lib.constantTimeEqual(stored, tokenHash)) return { error: "forbidden" };
    const ctx = await this.context();
    if (!lib.sameSigner(signer, ctx.signer)) return { error: "key_changed" };
    const bits = (await s.get("bits")) || lib.newBits();
    if (lib.getBit(bits, index)) return { revoked: true, alreadyRevoked: true };
    const next = bits.slice();
    lib.setBit(next, index);
    const list = await lib.liveStatusList(ctx.core, ctx.cfg, ctx.keys, monday, next, nowMs, [index]);
    // The bit and the list that shows it are stored together.
    const rec = { list, signer: ctx.signer, signedAtMs: nowMs, validUntilMs: Date.parse(list.validUntil) };
    await s.put({ bits: next, signed: rec });
    this.memo = rec;
    return { revoked: true, alreadyRevoked: false };
  }
}
