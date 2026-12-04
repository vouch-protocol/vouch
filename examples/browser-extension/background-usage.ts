/**
 * Example: how the extension's background service worker handles messages.
 *
 * This mirrors browser-extension/background.js and lib/bridge-migration.js,
 * the files the extension actually ships:
 *
 * 1. Storage is closed to content scripts as soon as the worker starts, so a
 *    web page cannot read the trusted contacts or the sidecar token.
 * 2. Every message is checked against its sender. Content scripts run inside
 *    web pages, so they get a short list of harmless actions. Signing, keys
 *    and settings are for the extension's own pages (the popup) only.
 * 3. Signing goes to the local signing sidecar (`vouch sidecar`, port 8877)
 *    through SidecarClient, with the sidecar's token as a bearer header. The
 *    sidecar's policy must list the extension's origin under
 *    network.allowedOrigins.
 */

import { SidecarClient, SidecarError } from '@vouch-protocol-official/sdk';

declare const chrome: any; // the extension API (install @types/chrome for full types)

const SIDECAR_URL = 'http://127.0.0.1:8877';
const TOKEN_KEY = 'vouch_bridge_token'; // where the popup saves the pasted sidecar token

// Actions a content script (a web page) may ask for. Everything else is
// refused unless the sender is one of the extension's own pages.
const CONTENT_SCRIPT_ACTIONS = ['lookupContact'];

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
            return lookupContact(message.email);
        case 'signContent':
            return signViaSidecar(message.content);
        case 'checkBridgeStatus':
            return { success: true, available: await isSidecarAvailable() };
        default:
            return { success: false, error: 'Unknown action' };
    }
}

async function lookupContact(email: unknown) {
    const result = await chrome.storage.local.get(['vouch_address_book']);
    const book = result.vouch_address_book || {};
    const found = typeof email === 'string' && Object.prototype.hasOwnProperty.call(book, email);
    return { success: true, found, contact: found ? book[email as string] : null };
}

// ============================================================================
// 3. Talk to the sidecar with its token
// ============================================================================

async function sidecarClient(timeout?: number): Promise<SidecarClient> {
    const stored = await chrome.storage.local.get([TOKEN_KEY]);
    const token = typeof stored[TOKEN_KEY] === 'string' ? stored[TOKEN_KEY].trim() : '';
    return new SidecarClient({ url: SIDECAR_URL, token, timeout });
}

async function isSidecarAvailable(): Promise<boolean> {
    try {
        await (await sidecarClient(2000)).health();
        return true;
    } catch {
        return false;
    }
}

async function signViaSidecar(content: unknown) {
    if (typeof content !== 'string' || content.length === 0) {
        return { success: false, error: 'Nothing to sign' };
    }
    try {
        // A sidecar started with --consent asks the person at the machine
        // first (naming this extension, from the browser's Origin header), so
        // give it time to wait for an answer.
        const signature = await (await sidecarClient(60000)).signContent(content);
        return { success: true, data: signature };
    } catch (error) {
        if (error instanceof SidecarError) {
            if (error.status === 401) return { success: false, error: 'Set the sidecar token in the popup' };
            if (error.status === 403) return { success: false, error: 'Signing was declined' };
        }
        return { success: false, error: 'Signing failed' };
    }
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

export { handleMessage, isExtensionPageSender, restrictStorageToExtension, signViaSidecar };
