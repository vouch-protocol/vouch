/**
 * Example: how the extension's background service worker handles messages.
 *
 * This mirrors browser-extension/background.js, the file the extension ships:
 *
 * 1. Storage is closed to content scripts as soon as the worker starts, so a
 *    web page cannot read the trusted contacts.
 * 2. Every message is checked against its sender. Content scripts run inside
 *    web pages, so they get a short list of harmless actions. Keys and
 *    contacts are for the extension's own pages (the popup) only.
 * 3. A short link is looked up only by an ID of the allowed shape, and only at
 *    our own service.
 */

declare const chrome: any; // the extension API (install @types/chrome for full types)

const API_BASE_URL = 'https://api.vouch-protocol.com';

// Actions a content script (a web page) may ask for. Everything else is
// refused unless the sender is one of the extension's own pages.
const CONTENT_SCRIPT_ACTIONS = ['lookupContact', 'fetchSignature'];

// ============================================================================
// 1. Keep storage away from content scripts
// ============================================================================

async function restrictStorageToExtension(): Promise<boolean> {
    const area = chrome.storage?.local;
    if (!area || typeof area.setAccessLevel !== 'function') return false;
    try {
        await area.setAccessLevel({ accessLevel: 'TRUSTED_CONTEXTS' });
        return true;
    } catch (error) {
        console.error('Could not restrict storage access', error);
        return false;
    }
}

// ============================================================================
// 2. Who sent the message?
// ============================================================================

function isExtensionPageSender(sender: any): boolean {
    // A message from a tab came from a content script in a web page.
    if (!sender || sender.tab) return false;
    if (sender.id && sender.id !== chrome.runtime.id) return false;
    const base = chrome.runtime.getURL('');
    return typeof sender.url === 'string' && sender.url.startsWith(base);
}

async function handleMessage(message: any, sender: any): Promise<any> {
    if (!CONTENT_SCRIPT_ACTIONS.includes(message?.action) && !isExtensionPageSender(sender)) {
        return { success: false, error: 'Not allowed from a web page' };
    }
    switch (message.action) {
        case 'lookupContact':
            return lookupContact(message.email, message.publicKey);
        case 'fetchSignature':
            return fetchSignature(message.id);
        default:
            return { success: false, error: 'Unknown action' };
    }
}

// A web page learns only whether the key matches the one you trusted.
async function lookupContact(email: unknown, publicKey: unknown) {
    const result = await chrome.storage.local.get(['vouch_address_book']);
    const book = result.vouch_address_book || {};
    const found = typeof email === 'string' && Object.prototype.hasOwnProperty.call(book, email);
    const matches = found && typeof publicKey === 'string' &&
        String(book[email as string].publicKey).toLowerCase() === publicKey.toLowerCase();
    return { success: true, found, matches };
}

// ============================================================================
// 3. Look up a short link
// ============================================================================

async function fetchSignature(id: unknown) {
    if (typeof id !== 'string' || !/^[A-Za-z0-9]{4,32}$/.test(id)) {
        return { success: false, error: 'Invalid signature id' };
    }
    const response = await fetch(`${API_BASE_URL}/verify/${id}`);
    return response.json();
}

// ============================================================================
// Wiring (only inside the extension)
// ============================================================================

if (typeof chrome !== 'undefined' && chrome.runtime?.id) {
    restrictStorageToExtension();
    chrome.runtime.onMessage.addListener((message: any, sender: any, sendResponse: any) => {
        handleMessage(message, sender)
            .then(sendResponse)
            .catch(() => sendResponse({ success: false, error: 'Request failed' }));
        return true; // keep the channel open for the async answer
    });
}

export { handleMessage, isExtensionPageSender, restrictStorageToExtension, fetchSignature };
