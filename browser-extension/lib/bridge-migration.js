/**
 * Vouch Extension - signing through the local sidecar (proxy mode)
 *
 * Handles:
 * 1. Detection of a running signing sidecar on this machine
 * 2. Key migration from chrome.storage (turned off, see below)
 * 3. Proxy mode for forwarding sign requests to the sidecar
 *
 * The "Bridge" is the signing sidecar (the Go vouch-sidecar binary), started
 * for the extension with its key in the OS keyring:
 *
 *   vouch sidecar --key keyring:<did> --policy vouch-policy.json
 *
 * The policy file asks for a consent prompt and allows this extension's
 * origin:
 *
 *   "signing": {"consent": "always"},
 *   "network": {"allowedOrigins": ["chrome-extension://<id>"]}
 *
 * Token: a browser caller must send the sidecar's token on every request. The
 * sidecar saves it in ~/.vouch/sidecar-token when network.allowedOrigins is
 * set (or uses VOUCH_SIDECAR_TOKEN); paste it in the extension popup (Me
 * tab). It is kept in extension storage and sent only from this background
 * script, never to a web page. The sidecar also checks the Origin header, so
 * this extension's origin must be in network.allowedOrigins.
 */

// =============================================================================
// Configuration
// =============================================================================

const BRIDGE_URL = 'http://127.0.0.1:8877';
const BRIDGE_CHECK_INTERVAL = 30000; // Check every 30 seconds

// Note: Using BRIDGE_STORAGE_KEYS to avoid conflict with background.js STORAGE_KEYS
const BRIDGE_STORAGE_KEYS = {
    MODE: 'vouch_mode',           // 'local' | 'proxy'
    SECRET_KEY: 'vouch_secret_key',
    PUBLIC_KEY: 'vouch_public_key',
    BRIDGE_DID: 'vouch_bridge_did',
    MIGRATED_AT: 'vouch_migrated_at',
    BRIDGE_TOKEN: 'vouch_bridge_token',
};

// =============================================================================
// Caller checks
// =============================================================================

/**
 * True only for messages sent by this extension's own pages (popup, options).
 * Content scripts run inside web pages, so they are never trusted with
 * privileged actions (signing, key export, identity, deleting contacts).
 */
function isExtensionPageSender(sender) {
    if (!sender || sender.tab) return false;
    if (sender.id && sender.id !== chrome.runtime.id) return false;
    const base = chrome.runtime.getURL('');
    return typeof sender.url === 'string' && sender.url.startsWith(base);
}

// =============================================================================
// Bridge Connection
// =============================================================================

/**
 * The Bridge token the user pasted in the popup, or ''.
 */
async function getBridgeToken() {
    try {
        const r = await chrome.storage.local.get([BRIDGE_STORAGE_KEYS.BRIDGE_TOKEN]);
        const t = r[BRIDGE_STORAGE_KEYS.BRIDGE_TOKEN];
        return typeof t === 'string' ? t.trim() : '';
    } catch (e) {
        return '';
    }
}

/**
 * fetch() to the Bridge with the token in the Authorization header. Only the
 * Bridge itself gets the request: a redirect is an error.
 */
async function bridgeFetch(path, options = {}) {
    const headers = Object.assign({}, options.headers);
    const token = await getBridgeToken();
    if (token) headers['Authorization'] = `Bearer ${token}`;
    return fetch(`${BRIDGE_URL}${path}`, Object.assign({}, options, { headers, redirect: 'error' }));
}

/**
 * Check if the sidecar is running and ready (it always holds a key once it
 * has started).
 */
async function isBridgeAvailable() {
    try {
        const controller = new AbortController();
        const timeoutId = setTimeout(() => controller.abort(), 2000);

        const response = await bridgeFetch('/health', {
            signal: controller.signal,
        });
        clearTimeout(timeoutId);

        if (!response.ok) return false;

        const data = await response.json();
        return data.ready === true;
    } catch (e) {
        return false;
    }
}

/**
 * Check if the sidecar has a key: a running sidecar always does.
 */
async function bridgeHasKeys() {
    return isBridgeAvailable();
}

/**
 * Get the sidecar's identity: its DID and its public key (Multikey).
 */
async function getBridgePublicKey() {
    const [didResponse, keyResponse] = await Promise.all([bridgeFetch('/did'), bridgeFetch('/pubkey')]);
    if (!didResponse.ok || !keyResponse.ok) {
        throw new Error('Failed to get the identity from the sidecar');
    }
    const did = await didResponse.json();
    const keys = await keyResponse.json();
    return { did: did.did, public_key: keys.publicKeyMultibase, fingerprint: keys.publicKeyMultibase.slice(-8) };
}

/**
 * Sign content via the sidecar (it asks the person first). The origin the
 * signature names is the browser's Origin header, never a body field.
 */
async function signViaBridge(content) {
    const response = await bridgeFetch('/sign/content', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ content }),
    });

    if (response.status === 403) {
        throw new Error('Signature request denied by user');
    }

    if (!response.ok) {
        const reason = (await response.text()).trim();
        throw new Error(reason || 'Signing failed');
    }

    return response.json();
}

// =============================================================================
// Migration Logic
// =============================================================================

/**
 * Check current mode
 */
async function getCurrentMode() {
    const result = await chrome.storage.local.get([BRIDGE_STORAGE_KEYS.MODE]);
    return result[BRIDGE_STORAGE_KEYS.MODE] || 'local';
}

/**
 * Set mode to proxy
 */
async function setProxyMode(bridgeDid) {
    await chrome.storage.local.set({
        [BRIDGE_STORAGE_KEYS.MODE]: 'proxy',
        [BRIDGE_STORAGE_KEYS.BRIDGE_DID]: bridgeDid,
        [BRIDGE_STORAGE_KEYS.MIGRATED_AT]: new Date().toISOString(),
    });
}

/**
 * Check if extension has local keys
 */
async function hasLocalKeys() {
    const result = await chrome.storage.local.get([
        BRIDGE_STORAGE_KEYS.SECRET_KEY,
        BRIDGE_STORAGE_KEYS.PUBLIC_KEY,
    ]);
    return !!(result[BRIDGE_STORAGE_KEYS.SECRET_KEY] && result[BRIDGE_STORAGE_KEYS.PUBLIC_KEY]);
}

const MIGRATION_DISABLED_MESSAGE =
    'Automatic key migration is turned off. Your private key stays in this extension. ' +
    'To use the Bridge, create a new key in the Bridge and share its public key with your contacts.';

/**
 * Export keys to Bridge Daemon (disabled until the Bridge supports pairing
 * with a shared secret; see exportKeysToBridge below).
 */
async function exportKeysToBridge() {
    // Disabled: the Bridge has no pairing step, so the extension cannot tell the
    // real Bridge from any other program listening on the same local port.
    // Sending the private key to an unauthenticated port would hand it to that program.
    throw new Error(MIGRATION_DISABLED_MESSAGE);
}

/**
 * Wipe local keys after successful migration
 */
async function wipeLocalKeys() {
    await chrome.storage.local.remove([
        BRIDGE_STORAGE_KEYS.SECRET_KEY,
        BRIDGE_STORAGE_KEYS.PUBLIC_KEY,
    ]);
    console.log('Vouch: Local keys wiped after migration');
}

/**
 * Full migration flow (disabled, see exportKeysToBridge). Nothing is sent and
 * no local key is removed.
 */
async function migrateKeysToBridge() {
    console.log('Vouch: Key migration requested');
    throw new Error(MIGRATION_DISABLED_MESSAGE);
}

// =============================================================================
// Proxy Mode Handlers
// =============================================================================

/**
 * Get identity - uses Bridge if in proxy mode
 */
async function getIdentity() {
    const mode = await getCurrentMode();

    if (mode === 'proxy' && await isBridgeAvailable()) {
        const bridgeKey = await getBridgePublicKey();
        return {
            publicKey: bridgeKey.public_key,
            did: bridgeKey.did,
            fingerprint: bridgeKey.fingerprint,
            mode: 'proxy',
        };
    }

    // Fall back to local
    const stored = await chrome.storage.local.get([BRIDGE_STORAGE_KEYS.PUBLIC_KEY]);
    if (!stored[BRIDGE_STORAGE_KEYS.PUBLIC_KEY]) {
        throw new Error('No keys available');
    }

    return {
        publicKey: stored[BRIDGE_STORAGE_KEYS.PUBLIC_KEY],
        mode: 'local',
    };
}

/**
 * Sign content - uses Bridge if in proxy mode
 */
async function signContent(content, origin) {
    const mode = await getCurrentMode();

    if (mode === 'proxy' && await isBridgeAvailable()) {
        console.log('Vouch: Signing via the sidecar (proxy mode)');
        return signViaBridge(content);
    }

    // Fall back to local signing
    console.log('Vouch: Signing locally');
    return signLocally(content, origin);
}

/**
 * Local signing (existing logic)
 */
async function signLocally(content, origin) {
    // This uses the existing local signing logic from background.js
    // Implementation depends on existing code
    throw new Error('Local signing not implemented in this module');
}

// =============================================================================
// UI Notification for Migration
// =============================================================================

/**
 * Show migration prompt to user
 */
async function showMigrationPrompt() {
    return null;  // Automatic migration is disabled.
}

// =============================================================================
// Periodic Bridge Check
// =============================================================================

let bridgeCheckInterval = null;

/**
 * Start checking for Bridge availability
 */
function startBridgeCheck() {
    if (bridgeCheckInterval) return;

    bridgeCheckInterval = setInterval(async () => {
        const bridgeAvailable = await isBridgeAvailable();
        const mode = await getCurrentMode();
        const localKeys = await hasLocalKeys();

        if (mode === 'proxy') {
            chrome.action.setBadgeText({ text: '' });
        }
    }, BRIDGE_CHECK_INTERVAL);

    // Run immediately
    setTimeout(() => bridgeCheckInterval, 0);
}

function stopBridgeCheck() {
    if (bridgeCheckInterval) {
        clearInterval(bridgeCheckInterval);
        bridgeCheckInterval = null;
    }
}

// =============================================================================
// Message Handlers (Extension API)
// =============================================================================

// Handle messages from popup or content scripts
chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    const privileged = ['setBridgeToken', 'getBridgeTokenSet', 'checkBridgeStatus', 'migrateKeys', 'getMigrationPrompt', 'getIdentity', 'signContent'];
    if (privileged.includes(message.action) && !isExtensionPageSender(sender)) {
        sendResponse({ success: false, error: 'Not allowed from a web page' });
        return false;
    }

    if (message.action === 'setBridgeToken') {
        (async () => {
            const t = typeof message.token === 'string' ? message.token.trim() : '';
            if (t) await chrome.storage.local.set({ [BRIDGE_STORAGE_KEYS.BRIDGE_TOKEN]: t });
            else await chrome.storage.local.remove([BRIDGE_STORAGE_KEYS.BRIDGE_TOKEN]);
            sendResponse({ success: true, tokenSet: !!t });
        })();
        return true;
    }

    if (message.action === 'getBridgeTokenSet') {
        (async () => {
            sendResponse({ success: true, tokenSet: !!(await getBridgeToken()) });
        })();
        return true;
    }

    if (message.action === 'checkBridgeStatus') {
        (async () => {
            const available = await isBridgeAvailable();
            const mode = await getCurrentMode();
            const hasKeys = await hasLocalKeys();
            const bridgeHas = await bridgeHasKeys();

            sendResponse({
                bridgeAvailable: available,
                mode: mode,
                hasLocalKeys: hasKeys,
                bridgeHasKeys: bridgeHas,
            });
        })();
        return true;
    }

    if (message.action === 'migrateKeys') {
        (async () => {
            try {
                const result = await migrateKeysToBridge();
                sendResponse({ success: true, ...result });
            } catch (error) {
                sendResponse({ success: false, error: error.message });
            }
        })();
        return true;
    }

    if (message.action === 'getMigrationPrompt') {
        (async () => {
            const prompt = await showMigrationPrompt();
            sendResponse(prompt);
        })();
        return true;
    }

    if (message.action === 'getIdentity') {
        (async () => {
            try {
                const identity = await getIdentity();
                sendResponse({ success: true, ...identity });
            } catch (error) {
                sendResponse({ success: false, error: error.message });
            }
        })();
        return true;
    }

    if (message.action === 'signContent') {
        (async () => {
            try {
                const result = await signContent(message.content, message.origin);
                sendResponse({ success: true, ...result });
            } catch (error) {
                sendResponse({ success: false, error: error.message });
            }
        })();
        return true;
    }
});

// Start Bridge check on extension load
startBridgeCheck();

console.log('Vouch: Bridge migration module loaded');

// =============================================================================
// Exports (for use in background.js)
// =============================================================================

if (typeof module !== 'undefined') {
    module.exports = {
        isBridgeAvailable,
        migrateKeysToBridge,
        getCurrentMode,
        getIdentity,
        signContent,
        showMigrationPrompt,
    };
}
