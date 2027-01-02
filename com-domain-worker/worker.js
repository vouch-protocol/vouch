/**
 * Answers for the vouch-protocol.com apex now that the website lives at
 * vouch-protocol.org.
 *
 * Two kinds of request arrive here:
 *
 *   1. Identifier URLs. JSON-LD context and vocabulary URLs, did:web documents
 *      and credential status lists are named with the .com host inside signed
 *      credentials and resolver configuration, so they keep answering on .com
 *      with an ordinary response. They are fetched from the site and returned
 *      as they are. A JSON-LD context or vocabulary is named without a file
 *      extension and is answered from its .jsonld file on the site. A did:web
 *      document is answered from the .com copy the site keeps under
 *      /.well-known/com/, because the site's own did.json files now name
 *      did:web:vouch-protocol.org.
 *   2. Pages. Everything else gets a permanent redirect to the same path on
 *      the site.
 *
 * The verify, API and C2PA routes on this host belong to other Workers. Their
 * own, more specific routes match first, and this Worker hands such a request
 * straight to the origin if one ever reaches it.
 */

const DEFAULT_SITE = 'https://vouch-protocol.org';

// Path prefixes that name protocol identifiers.
const IDENTIFIER_PREFIXES = [
    '/.well-known/',
    '/contexts/',
    '/schemas/',
    '/ns/',
    '/credentials/',
    '/attribution/',
    '/covenants/',
    '/xmp/',
    '/pacing/',
    '/budget/',
    '/audit/',
    '/ext/',
];

// Single files that tools fetch by their .com address.
const IDENTIFIER_FILES = ['/funding.json', '/install.sh'];

// Paths served by other Workers on this host.
const OTHER_WORKER_PREFIXES = ['/v/', '/api/', '/.well-known/c2pa-'];

// JSON-LD documents. A credential names its context without a file extension
// (https://vouch-protocol.com/contexts/v1), while the site publishes the file
// as contexts/v1.jsonld. Under these prefixes a path is answered from the
// matching .jsonld file and labelled as JSON-LD, readable from any origin.
const JSONLD_PREFIXES = ['/contexts/', '/ns/'];
const JSONLD_TYPE = 'application/ld+json';

// did:web:vouch-protocol.com and its sub-DIDs. The site serves the .org
// identity at /.well-known/did.json and /<name>/did.json, and keeps the .com
// documents (same keys, ids on .com) under this folder.
const COM_DID_FOLDER = '/.well-known/com';

// Response headers carried over from the site for an identifier URL.
const PASSED_HEADERS = ['content-type', 'cache-control', 'etag', 'last-modified', 'access-control-allow-origin'];

const MAX_SITE_HOPS = 3;

function siteOrigin(env) {
    const configured = env && env.SITE_ORIGIN ? String(env.SITE_ORIGIN) : DEFAULT_SITE;
    const url = new URL(configured);
    if (url.protocol !== 'https:' || url.origin !== configured.replace(/\/+$/, '')) {
        throw new Error('SITE_ORIGIN must be a plain https origin');
    }
    return url.origin;
}

/** Sort a request path into "other" (another Worker's), "identifier" or "page". */
export function classify(pathname) {
    if (OTHER_WORKER_PREFIXES.some((prefix) => pathname.startsWith(prefix))) return 'other';
    if (pathname.endsWith('/did.json')) return 'identifier';
    if (IDENTIFIER_FILES.includes(pathname)) return 'identifier';
    if (IDENTIFIER_PREFIXES.some((prefix) => pathname.startsWith(prefix))) return 'identifier';
    return 'page';
}

/**
 * The site file behind a JSON-LD identifier, or null when the path is not one.
 * A path that already names a .jsonld or .json file is served as it is.
 */
export function jsonldSource(pathname) {
    if (!JSONLD_PREFIXES.some((prefix) => pathname.startsWith(prefix))) return null;
    if (pathname.endsWith('/') || /\.(jsonld|json)$/.test(pathname)) return null;
    return `${pathname}.jsonld`;
}

/**
 * The site file that holds the .com DID document for a did.json path, or null
 * when the path is not a DID document.
 */
export function comDidSource(pathname) {
    if (!pathname.endsWith('/did.json')) return null;
    if (pathname === '/.well-known/did.json') return `${COM_DID_FOLDER}/did.json`;
    return COM_DID_FOLDER + pathname;
}

function text(status, body, extra = {}) {
    return new Response(body, {
        status,
        headers: { 'content-type': 'text/plain; charset=utf-8', 'x-content-type-options': 'nosniff', ...extra },
    });
}

/**
 * Fetch one identifier file from the site. Only the site origin is ever
 * contacted: a redirect is followed when it stays on that origin and refused
 * otherwise. The query string and the caller's headers are not sent on.
 */
async function fetchFromSite(origin, pathname, method, fetchImpl) {
    let target = origin + pathname;
    for (let hop = 0; hop < MAX_SITE_HOPS; hop += 1) {
        const url = new URL(target);
        if (url.origin !== origin) return null;
        const response = await fetchImpl(url.toString(), { method, redirect: 'manual', headers: { accept: '*/*' } });
        if (response.status < 300 || response.status >= 400) return response;
        const location = response.headers.get('location');
        if (!location) return null;
        target = new URL(location, url).toString();
    }
    return null;
}

async function serveIdentifier(origin, pathname, method, fetchImpl) {
    if (method !== 'GET' && method !== 'HEAD') {
        return text(405, 'Method not allowed\n', { allow: 'GET, HEAD' });
    }
    const jsonld = jsonldSource(pathname);
    const comDid = comDidSource(pathname);
    // A DID document is read from the .com copy first. When the site has no
    // such copy (it answers 404), the same path is read as before, so this
    // Worker can go live before or after the site starts keeping the copies.
    // Should that fallback ever hand back a .org document, its id names .org
    // and every resolver refuses it for the .com DID.
    const sources = comDid ? [comDid, pathname] : [jsonld || pathname];
    let response;
    try {
        for (const source of sources) {
            response = await fetchFromSite(origin, source, method, fetchImpl);
            if (response === null || (response.status !== 404 && response.status !== 410)) break;
        }
    } catch (error) {
        return text(502, 'The site could not be reached\n');
    }
    if (response === null) return text(502, 'The site returned an unexpected redirect\n');
    if (response.status === 404 || response.status === 410) return text(404, 'Not found\n');
    if (response.status !== 200) return text(502, 'The site returned an unexpected response\n');

    const headers = new Headers({ 'x-content-type-options': 'nosniff' });
    for (const name of PASSED_HEADERS) {
        const value = response.headers.get(name);
        if (value) headers.set(name, value);
    }
    if (jsonld) {
        headers.set('content-type', JSONLD_TYPE);
        headers.set('access-control-allow-origin', '*');
    }
    return new Response(method === 'HEAD' ? null : response.body, { status: 200, headers });
}

export async function handle(request, env, fetchImpl = fetch) {
    const origin = siteOrigin(env);
    const url = new URL(request.url);
    const kind = classify(url.pathname);

    if (kind === 'other') return fetchImpl(request);
    if (kind === 'identifier') return serveIdentifier(origin, url.pathname, request.method, fetchImpl);

    // The path always starts with a slash, so the redirect cannot leave the site.
    return new Response(null, {
        status: 301,
        headers: { location: origin + url.pathname + url.search, 'cache-control': 'public, max-age=3600' },
    });
}

export default {
    fetch(request, env) {
        return handle(request, env);
    },
};
