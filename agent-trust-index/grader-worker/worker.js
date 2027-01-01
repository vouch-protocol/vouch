/**
 * Agent Trust Index grader, as a Cloudflare Worker.
 *
 * The browser cannot fetch an arbitrary domain's did.json (CORS), so the live
 * "grade your agent" form on the Index page calls this worker, which resolves
 * the DID server-side and returns a grade. It is a faithful port of the Python
 * `vouch grade` scoring: 60 points for a resolvable did:web, 40 for a usable
 * verification method, with post-quantum, revocation, and agent-card identity
 * reported as extra signals that do not change the score. Every signal comes
 * from evidence.js, the same identity and evidence checks as vouch/profiles/reputation/grade.py,
 * and every fetch goes through its guarded fetcher.
 *
 * Endpoints:
 *   GET /grade?domain=example.com   -> JSON report
 *   GET /badge?domain=example.com   -> SVG badge
 *
 * No secrets, no storage. Public, read-only grading.
 */

import {
  CARD_MAX_BYTES,
  CARD_PATHS,
  DID_DOCUMENT_MAX_BYTES,
  MAX_VALUES,
  NOT_JSON,
  TOO_LARGE,
  TOO_MANY_VALUES,
  STATUS_LIST_MAX_BYTES,
  didSignals,
  guardedFetchJson,
  readTyped,
  scoreSignals,
} from "./evidence.js";

const GRADE_COLORS = { A: "#22c55e", B: "#84cc16", C: "#eab308", D: "#f97316", F: "#ef4444" };

const CORS = {
  "Access-Control-Allow-Origin": "*",
  "Access-Control-Allow-Methods": "GET, OPTIONS",
  "Access-Control-Allow-Headers": "Content-Type",
};

export default {
  async fetch(request) {
    const url = new URL(request.url);
    if (request.method === "OPTIONS") {
      return new Response(null, { headers: CORS });
    }
    const typed = readTyped(url.searchParams.get("domain"));
    const domain = typed?.domain;
    if (!domain) {
      return json({ error: "invalid_or_missing_domain" }, 400);
    }

    let report;
    try {
      report = await grade(domain);
      if (typed.note) report.note = typed.note;
    } catch {
      // Never a bare error page: the form reads this answer, with CORS.
      return json({ error: "grading_failed", domain }, 502);
    }

    if (url.pathname === "/badge") {
      return new Response(badgeSvg(report), {
        headers: {
          ...CORS,
          "Content-Type": "image/svg+xml",
          "Cache-Control": "public, max-age=300",
        },
      });
    }
    return json(report, 200);
  },
};

function json(body, status) {
  // An answer about a domain may be kept for five minutes; an error never.
  const cache = status === 200 ? "public, max-age=300" : "no-store";
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...CORS, "Content-Type": "application/json", "Cache-Control": cache },
  });
}

async function grade(domain) {
  const did = `did:web:${domain}`;
  // One DNS answer per host for the whole grade.
  const dns = new Map();
  // What every fetch refuses: a document larger or holding more values than
  // the grader reads.
  const limits = { tooLarge: TOO_LARGE, maxValues: MAX_VALUES, tooMany: TOO_MANY_VALUES, dns };
  // No redirects for the DID document, as in did:web resolution. The document
  // and the cards are fetched at the same time, so a slow host costs one
  // deadline and not three.
  const [didDoc, ...cards] = await Promise.all([
    guardedFetchJson(`https://${domain}/.well-known/did.json`, {
      maxBytes: DID_DOCUMENT_MAX_BYTES,
      maxRedirects: 0,
      notJson: NOT_JSON,
      ...limits,
    }),
    ...CARD_PATHS.map((path) => guardedFetchJson(`https://${domain}${path}`, { maxBytes: CARD_MAX_BYTES, ...limits })),
  ]);
  const fetchList = (u) => guardedFetchJson(u, { maxBytes: STATUS_LIST_MAX_BYTES, ...limits });
  const signals = await didSignals(did, didDoc, cards, fetchList, new Date());

  return { domain, ...scoreSignals(signals), signals, fixes: fixIts(signals) };
}

function found(s, key) {
  const reason = (s.reasons || {})[key];
  return reason ? ` Found: ${reason}.` : "";
}

function fixIts(s) {
  const fixes = [];
  if (!s.has_did)
    fixes.push(
      "Publish a did:web. Run `vouch init --domain yourdomain.com`, then serve the DID document that `vouch did-document` prints at https://yourdomain.com/.well-known/did.json, with its `id` set to did:web:yourdomain.com." +
        found(s, "has_did")
    );
  if (!s.has_verification_method)
    fixes.push(
      "Add a verificationMethod with your public key to the DID document, as a JWK or a Multikey of a type the grader reads (Ed25519, ML-DSA-44, SLH-DSA-SHA2-128s, P-256, P-384, secp256k1 or RSA), so others can verify what you sign." +
        (s.has_did ? found(s, "has_verification_method") : "")
    );
  if (!s.pq_ready)
    fixes.push(
      "Add an ML-DSA-44 key to your DID document (a Multikey verification method holding the 1312-byte public key, listed in assertionMethod) and sign with `sign_post_quantum`, so credentials survive a future quantum break." +
        found(s, "pq_ready")
    );
  if (!s.has_revocation)
    fixes.push(
      "Publish a signed BitstringStatusListCredential at an https URL and list it in your DID document as a `BitstringStatusList` service, so a revocation can be published and discovered." +
        found(s, "has_revocation")
    );
  if (!s.has_card_identity) {
    const text =
      s.card_identity === "declared"
        ? "Sign your agent card with `sign_agent_card`, using a key in your DID document's assertionMethod, so a counterparty can verify the identity the card names."
        : "Publish an agent card at /.well-known/agent-card.json and sign it with `sign_agent_card`, using a key in your DID document's assertionMethod, so a counterparty can tie the card to a verifiable identity.";
    fixes.push(text + found(s, "card_identity"));
  }
  return fixes;
}

function badgeSvg(report) {
  const color = GRADE_COLORS[report.grade] || "#9ca3af";
  const label = "agent trust";
  const value = `${report.grade} (${report.score})`;
  const labelW = 7 * label.length + 16;
  const valueW = 7 * value.length + 16;
  const total = labelW + valueW;
  return (
    `<svg xmlns="http://www.w3.org/2000/svg" width="${total}" height="20" role="img" ` +
    `aria-label="${label}: ${value}">` +
    `<rect width="${total}" height="20" rx="3" fill="#555"/>` +
    `<rect x="${labelW}" width="${valueW}" height="20" rx="3" fill="${color}"/>` +
    `<rect x="${labelW}" width="4" height="20" fill="${color}"/>` +
    `<g fill="#fff" font-family="Verdana,DejaVu Sans,sans-serif" font-size="11">` +
    `<text x="${Math.round(labelW / 2)}" y="14" text-anchor="middle">${label}</text>` +
    `<text x="${Math.round(labelW + valueW / 2)}" y="14" text-anchor="middle">${value}</text>` +
    `</g></svg>`
  );
}
