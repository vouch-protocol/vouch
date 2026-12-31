/**
 * Vouch Protocol - Content Script
 * 
 * Scans the page DOM for Vouch signature blocks and verifies them.
 * Displays trust badges with Vouch logo based on Address Book lookup.
 * Supports multiple signature formats (short URL, Base64, hex).
 */

// =============================================================================
// Constants
// =============================================================================

// Vouch logo as Base64 data URI (embedded for cross-origin compatibility)
const VOUCH_LOGO_DATA_URI = 'data:image/png;base64,iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAABHNCSVQICAgIfAhkiAAAAAlwSFlzAAAAdgAAAHYBTnsmCAAAABl0RVh0U29mdHdhcmUAd3d3Lmlua3NjYXBlLm9yZ5vuPBoAAAGtSURBVDiNpZM9a8JQFIZ9b8wUIoKDg4uD4FR0kC4iCIVOgm5OHV0cXJ0EwcXRpYuji4uLs6OToIuIoCCIIIJKBxERRQwomhgTEzXH6RIJET8qvc7nPOe+l3tHAID/2Py+iOd5KpUKBEGo1+scx6nT6XQ8Hv/1B4vFws3NjdPpdLvdhqqqsVgsk8nALyWTSY7jFolEUqlUJpNpt9ttNpuVSiUcDsM/vl5fX19dXTUajdXV1XA4HI1Go9FoPB4vl8tOp3N7e+t2u7+lEolEq9VqtVobGxuhUEgURUmSJEkKBoNLS0tQXl9f7+zsZLNZq9Xa7XZlWeZ5XhCEUCi0vr4eCAS8Xi8cP3BxcUEQhCzLhUKhXC7H4/FUKhWPx0OhED4hEAi43e5isQjF1dVVu90WRVGSpGw2m81mg8FgMBgMBALr6+tut9vlcsHlcslxnM/n83g8VqvVbrdbrVaXy7Wzs/MDVlZWVlZWEolEJpMpFAocx71+P4FA4PuE/c8FNzc3ZFkulyuVSo7jKpVKuVz2eDxLS0sLvxd8UjweVyqVOEEsFgvhcBh+6C90K3TLWyqqJAAAAABJRU5ErkJggg==';

// Strict shapes for the fields a block may carry. Anything else is not a block.
const EMAIL_RE = '[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9-]{1,63}(?:\\.[A-Za-z0-9-]{1,63})*\\.[A-Za-z]{2,24}';
const B64_KEY_RE = '[A-Za-z0-9_-]{43,44}';      // 32 bytes, base64url
const B64_SIG_RE = '[A-Za-z0-9_-]{86,88}';      // 64 bytes, base64url
const HEX_KEY_RE = '[a-fA-F0-9]{64}';
const HEX_SIG_RE = '[a-fA-F0-9]{128}';
// Links to our own service, the only ones a block may name: the short link and
// the two older addresses. The ID is the one group.
const LINK_RE = '(?:https://)?(?:vch\\.sh/|v\\.vouch-protocol\\.com/(?:p/)?|vouch-protocol\\.com/v/)' +
    '([A-Za-z0-9]{4,32})(?![A-Za-z0-9_-])';
// The signed text of a [Signed] block. It never runs into the next block.
const TEXT_RE = '((?:(?!\\[Signed\\])[\\s\\S])*?)';

// Detection patterns for the block formats the extension has copied
const PATTERNS = {
    // Current short format: ✅ Signed by NAME 🔗 link. NAME is not checked and
    // not used: who signed comes from the record the link points at.
    badge: new RegExp(`✅\\s*Signed\\s+by\\s[^\\n]{1,254}?\\s*🔗\\s*${LINK_RE}`),
    // Short URL format: [Signed] ... By: email 🔗 url
    short: new RegExp(`\\[Signed\\]\\s*${TEXT_RE}\\s*---\\s*By:\\s*(${EMAIL_RE})\\s*🔗\\s*${LINK_RE}`),
    // Base64 format: [Signed] ... By: email Key: base64 Sig: base64
    base64: new RegExp(`\\[Signed\\]\\s*${TEXT_RE}\\s*---\\s*By:\\s*(${EMAIL_RE})\\s*Key:\\s*(${B64_KEY_RE})\\s*Sig:\\s*(${B64_SIG_RE})`),
    // Legacy hex format: [Signed] ... Signed-by: email Key: hex Sig: hex
    hex: new RegExp(`\\[Signed\\]\\s*${TEXT_RE}\\s*---\\s*Signed-by:\\s*(${EMAIL_RE})\\s*Key:\\s*(${HEX_KEY_RE})\\s*Sig:\\s*(${HEX_SIG_RE})`),
};
const ANY_BLOCK_RE = Object.values(PATTERNS).map((p) => p.source).join('|');

const VERIFICATION_STATES = {
    UNKNOWN: 'unknown',   // Signature is valid but the key is not pinned by the user
    VERIFIED: 'verified', // Email + key match a key the user pinned
    CONFLICT: 'conflict', // Email known but key different
    INVALID: 'invalid',   // Signature doesn't verify
    UNREAD: 'unread',     // The signed record could not be fetched
    LOADING: 'loading',   // Fetching from API
};

const STATE_STYLES = {
    [VERIFICATION_STATES.UNKNOWN]: {
        badge: '🔵',
        color: '#6b7280',
        bgColor: 'rgba(107, 114, 128, 0.1)',
        label: 'Not verified',
        description: 'Not verified. Open Vouch Protocol to check this signer',
    },
    [VERIFICATION_STATES.VERIFIED]: {
        badge: '✅',
        color: '#10b981',
        bgColor: 'rgba(16, 185, 129, 0.1)',
        label: 'Verified by Vouch',
        description: 'This matches a key you trusted',
    },
    [VERIFICATION_STATES.CONFLICT]: {
        badge: '⚠️',
        color: '#ef4444',
        bgColor: 'rgba(239, 68, 68, 0.1)',
        label: 'Identity Changed!',
        description: 'WARNING: Key different from the key you trusted',
    },
    [VERIFICATION_STATES.INVALID]: {
        badge: '❌',
        color: '#ef4444',
        bgColor: 'rgba(239, 68, 68, 0.1)',
        label: 'Invalid Signature',
        description: 'Signature verification failed',
    },
    [VERIFICATION_STATES.UNREAD]: {
        badge: '❔',
        color: '#6b7280',
        bgColor: 'rgba(107, 114, 128, 0.1)',
        label: 'Could not check',
        description: 'The signed record could not be read',
    },
    [VERIFICATION_STATES.LOADING]: {
        badge: '⏳',
        color: '#6b7280',
        bgColor: 'rgba(107, 114, 128, 0.1)',
        label: 'Verifying...',
        description: 'Fetching signature data',
    },
};

// =============================================================================
// Helper Functions
// =============================================================================

function fromHex(hex) {
    const bytes = new Uint8Array(hex.length / 2);
    for (let i = 0; i < bytes.length; i++) {
        bytes[i] = parseInt(hex.substr(i * 2, 2), 16);
    }
    return bytes;
}

function fromBase64(base64) {
    let padded = base64.replace(/-/g, '+').replace(/_/g, '/');
    while (padded.length % 4) {
        padded += '=';
    }
    const binString = atob(padded);
    return new Uint8Array([...binString].map((c) => c.charCodeAt(0)));
}

function stringToBytes(str) {
    return new TextEncoder().encode(str);
}

function verifySignature(message, signature, publicKey) {
    try {
        const messageBytes = stringToBytes(message);

        // Detect signature format
        let signatureBytes;
        if (signature.length === 128 && /^[a-fA-F0-9]+$/.test(signature)) {
            signatureBytes = fromHex(signature);
        } else {
            signatureBytes = fromBase64(signature);
        }

        // Detect public key format
        let publicKeyBytes;
        if (publicKey.length === 64 && /^[a-fA-F0-9]+$/.test(publicKey)) {
            publicKeyBytes = fromHex(publicKey);
        } else {
            publicKeyBytes = fromBase64(publicKey);
        }

        return nacl.sign.detached.verify(messageBytes, signatureBytes, publicKeyBytes);
    } catch (e) {
        console.error('Vouch: Verification error:', e);
        return false;
    }
}

// =============================================================================
// DOM Scanner
// =============================================================================

// Text in these is not part of what a reader sees as a post.
const SKIP_TAGS = ['SCRIPT', 'STYLE', 'NOSCRIPT', 'TEMPLATE', 'TEXTAREA', 'INPUT', 'SELECT'];
const LINE_TAGS = ['ADDRESS', 'ARTICLE', 'ASIDE', 'BLOCKQUOTE', 'DD', 'DIV', 'DL', 'DT', 'FIGURE',
    'FOOTER', 'H1', 'H2', 'H3', 'H4', 'H5', 'H6', 'HEADER', 'HR', 'LI', 'MAIN', 'NAV', 'OL', 'P',
    'PRE', 'SECTION', 'TABLE', 'TD', 'TH', 'TR', 'UL'];
const INLINE_TAGS = ['A', 'B', 'EM', 'FONT', 'I', 'SPAN', 'STRONG', 'U'];

// The page's text as one string, with a line break where the page shows one,
// and where each text node sits in it. A pasted block is often split over
// several nodes: line breaks, paragraphs and links.
function pageText(root) {
    let text = '';
    const nodes = [];
    const newLine = () => { if (text && !text.endsWith('\n')) text += '\n'; };
    const walk = (node) => {
        if (node.nodeType === Node.TEXT_NODE) {
            nodes.push({ node, start: text.length });
            text += node.data;
            return;
        }
        if (node.nodeType !== Node.ELEMENT_NODE) return;
        const tag = String(node.tagName).toUpperCase();
        // Never touch a post that is still being written, or our own badges.
        if (SKIP_TAGS.includes(tag) || node.isContentEditable ||
            node.classList.contains('vouch-processed') || node.classList.contains('vouch-notification')) return;
        if (tag === 'BR') { text += '\n'; return; }
        const line = LINE_TAGS.includes(tag);
        if (line) newLine();
        for (const child of node.childNodes) walk(child);
        if (line) newLine();
    };
    walk(root);
    return { text, nodes };
}

// The blocks on the page, each with the first and last text node it covers.
function findVouchBlocks() {
    const { text, nodes } = pageText(document.body);
    const blocks = [];
    let i = 0;
    for (const match of text.matchAll(new RegExp(ANY_BLOCK_RE, 'g'))) {
        const end = match.index + match[0].length;
        while (i + 1 < nodes.length && nodes[i + 1].start <= match.index) i++;
        let j = i;
        while (j + 1 < nodes.length && nodes[j + 1].start < end) j++;
        blocks.push({
            raw: match[0],
            first: nodes[i].node,
            last: nodes[j].node,
            offset: match.index - nodes[i].start,
        });
    }
    return blocks;
}

function parseVouchBlock(text) {
    const badgeMatch = text.match(PATTERNS.badge);
    if (badgeMatch) {
        return { fullMatch: badgeMatch[0], format: 'badge', text: '', email: '', shortId: badgeMatch[1] };
    }

    const shortMatch = text.match(PATTERNS.short);
    if (shortMatch) {
        return {
            fullMatch: shortMatch[0],
            format: 'short',
            text: shortMatch[1].trim(),
            email: shortMatch[2].trim(),
            shortId: shortMatch[3],
        };
    }

    const base64Match = text.match(PATTERNS.base64);
    if (base64Match) {
        return {
            fullMatch: base64Match[0],
            format: 'base64',
            text: base64Match[1].trim(),
            email: base64Match[2].trim(),
            publicKey: base64Match[3].trim(),
            signature: base64Match[4].trim(),
        };
    }

    const hexMatch = text.match(PATTERNS.hex);
    if (hexMatch) {
        return {
            fullMatch: hexMatch[0],
            format: 'hex',
            text: hexMatch[1].trim(),
            email: hexMatch[2].trim(),
            publicKey: hexMatch[3].trim().toLowerCase(),
            signature: hexMatch[4].trim().toLowerCase(),
        };
    }

    return null;
}

// =============================================================================
// Verification
// =============================================================================

// One lookup per ID on a page. A failed one is asked again next time.
const LOOKUPS = new Map();

function lookupSignature(id) {
    if (!LOOKUPS.has(id)) {
        LOOKUPS.set(id, new Promise((resolve) => {
            chrome.runtime.sendMessage({ action: 'fetchSignature', id }, (response) => {
                if (!response || !response.success) LOOKUPS.delete(id);
                resolve(response);
            });
        }));
    }
    return LOOKUPS.get(id);
}

const sameWords = (a, b) => a.replace(/\s+/g, ' ').trim() === b.replace(/\s+/g, ' ').trim();

async function verifyVouchBlock(parsed) {
    const invalid = { state: VERIFICATION_STATES.INVALID, parsed };
    const unread = { state: VERIFICATION_STATES.UNREAD, parsed };

    // For a link, fetch the signed record from our service first
    if (parsed.shortId) {
        try {
            const response = await lookupSignature(parsed.shortId);
            if (!response || !response.success) return unread;
            const keyOk = typeof response.key === 'string' &&
                new RegExp(`^(?:${B64_KEY_RE}|${HEX_KEY_RE})$`).test(response.key);
            const sigOk = typeof response.sig === 'string' &&
                new RegExp(`^(?:${B64_SIG_RE}|${HEX_SIG_RE})$`).test(response.sig);
            if (typeof response.text !== 'string' || !keyOk || !sigOk) return invalid;
            if (parsed.format === 'badge') {
                if (typeof response.email !== 'string' ||
                    !new RegExp(`^${EMAIL_RE}$`).test(response.email)) return invalid;
                parsed.email = response.email;
            } else if (!sameWords(parsed.text, response.text)) {
                // The text on the page is not the text that was signed.
                return invalid;
            }
            parsed.text = response.text;
            parsed.publicKey = response.key;
            parsed.signature = response.sig;
        } catch (error) {
            console.error('Vouch: Failed to fetch signature:', error);
            return invalid;
        }
    }

    // Verify the cryptographic signature. A page may have turned spaces into
    // non-breaking ones or wrapped the lines: whichever reading verifies is the
    // signed text, and it is the one shown.
    const readings = [parsed.text, parsed.text.replace(/\u00a0/g, ' '), parsed.text.replace(/\s+/g, ' ')];
    const signedText = readings.find((text) =>
        verifySignature(`${text}\n---\nBy: ${parsed.email}`, parsed.signature, parsed.publicKey) ||
        // Legacy message format
        verifySignature(`${text}\n---\nSigned-by: ${parsed.email}`, parsed.signature, parsed.publicKey));
    if (signedText === undefined) return invalid;
    parsed.text = signedText;

    // Look up in Address Book. The background compares the keys and answers
    // only whether they match: the saved key and where it was trusted never
    // reach this script, so they can never reach the page.
    return new Promise((resolve) => {
        chrome.runtime.sendMessage(
            { action: 'lookupContact', email: parsed.email, publicKey: parsed.publicKey },
            (response) => {
                if (response && response.found) {
                    if (response.matches === true) {
                        resolve({ state: VERIFICATION_STATES.VERIFIED, parsed });
                    } else {
                        resolve({ state: VERIFICATION_STATES.CONFLICT, parsed });
                    }
                } else {
                    // Never pin automatically. The user has to choose to trust this key.
                    resolve({ state: VERIFICATION_STATES.UNKNOWN, parsed });
                }
            }
        );
    });
}

// =============================================================================
// UI Rendering
// =============================================================================

function keyFingerprint(key) {
    const k = String(key || '');
    return k.length > 24 ? k.substring(0, 12) + '...' + k.substring(k.length - 8) : k;
}

// What the page is shown for a result. A key that differs from the one the
// user trusted for this email looks exactly like an unknown signer in the
// page: the page itself may have posted the block to learn which emails the
// user trusts. The warning and its details are shown by the extension (its
// toolbar badge and popup) instead.
function pageState(state) {
    return state === VERIFICATION_STATES.CONFLICT ? VERIFICATION_STATES.UNKNOWN : state;
}

function buildBadge(result) {
    const parsed = result.parsed;
    const shown = pageState(result.state);
    const stateInfo = STATE_STYLES[shown];

    // Create wrapper
    const wrapper = document.createElement('div');
    wrapper.className = `vouch-block vouch-block-${shown} vouch-processed`;
    wrapper.style.cssText = `
    border: 2px solid ${stateInfo.color};
    border-radius: 12px;
    padding: 16px;
    margin: 12px 0;
    background: ${stateInfo.bgColor};
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    box-shadow: 0 2px 8px rgba(0,0,0,0.1);
  `;

    // Header with Vouch logo and badge
    const header = document.createElement('div');
    header.style.cssText = `
    display: flex;
    align-items: center;
    gap: 10px;
    margin-bottom: 12px;
    font-weight: 600;
    color: ${stateInfo.color};
  `;
    const logoImg = document.createElement('img');
    logoImg.src = VOUCH_LOGO_DATA_URI;
    logoImg.alt = 'Vouch';
    logoImg.style.cssText = 'width: 20px; height: 20px; border-radius: 4px;';
    const badgeSpan = document.createElement('span');
    badgeSpan.style.cssText = 'font-size: 1.1em;';
    badgeSpan.textContent = stateInfo.badge;
    const labelSpan = document.createElement('span');
    labelSpan.textContent = stateInfo.label;
    header.appendChild(logoImg);
    header.appendChild(badgeSpan);
    header.appendChild(labelSpan);

    // Signed content
    const content = document.createElement('div');
    content.style.cssText = `
    background: white;
    color: #1e293b;
    padding: 14px;
    border-radius: 8px;
    margin: 12px 0;
    white-space: pre-wrap;
    line-height: 1.5;
    font-size: 0.95em;
    border: 1px solid rgba(0,0,0,0.05);
  `;
    content.textContent = parsed.text || stateInfo.description;

    // Footer with signer info
    const footer = document.createElement('div');
    footer.style.cssText = `
    font-size: 0.85em;
    color: #64748b;
    margin-top: 12px;
    padding-top: 12px;
    border-top: 1px solid rgba(0,0,0,0.1);
  `;

    const keyDisplay = parsed.publicKey
        ? parsed.publicKey.substring(0, 16) + '...'
        : 'via short link';

    const signerLine = document.createElement('div');
    signerLine.style.cssText = 'margin-bottom: 4px;';
    const signerLabel = document.createElement('strong');
    signerLabel.textContent = 'Signed by: ';
    signerLine.appendChild(signerLabel);
    signerLine.appendChild(document.createTextNode(parsed.email || 'unknown'));
    footer.appendChild(signerLine);

    const keyLine = document.createElement('div');
    const keyLabel = document.createElement('strong');
    keyLabel.textContent = 'Key: ';
    const keyCode = document.createElement('code');
    keyCode.style.cssText = 'font-size: 0.85em; background: rgba(0,0,0,0.05); padding: 2px 6px; border-radius: 4px;';
    keyCode.textContent = keyDisplay;
    keyLine.appendChild(keyLabel);
    keyLine.appendChild(keyCode);
    footer.appendChild(keyLine);

    // Unknown signer: offer an explicit, user-driven trust step.
    if (shown === VERIFICATION_STATES.UNKNOWN && parsed.publicKey) {
        const note = document.createElement('div');
        note.style.cssText = 'margin-top: 12px; font-size: 0.9em;';
        note.textContent = 'Not verified. Open Vouch Protocol from the toolbar to check this signer. ' +
            'Anyone can sign with any email address, so trust this key only if you know it belongs to this person.';
        const button = document.createElement('button');
        button.type = 'button';
        button.textContent = 'Trust this key';
        button.style.cssText = 'margin-top: 8px; padding: 6px 12px; border-radius: 6px; border: 1px solid #6b7280; background: white; color: #1e293b; cursor: pointer;';
        button.addEventListener('click', (event) => {
            // A script on the page cannot trigger this: only a real click counts.
            if (!event.isTrusted) return;
            const origin = location.origin;
            const ok = confirm(
                'Trust this key for ' + parsed.email + '?\n\nKey: ' + keyFingerprint(parsed.publicKey) +
                '\nSeen on: ' + origin + '\n\nOnly continue if you know this key belongs to that person.'
            );
            if (!ok) return;
            chrome.runtime.sendMessage({
                action: 'pinContact',
                email: parsed.email,
                publicKey: parsed.publicKey,
            }, (response) => {
                button.disabled = true;
                button.textContent = response && response.success
                    ? 'Trusted (reload to refresh badge)'
                    : 'Not saved: open Vouch Protocol to check this signer';
            });
        });
        footer.appendChild(note);
        footer.appendChild(button);
    }

    wrapper.appendChild(header);
    wrapper.appendChild(content);
    wrapper.appendChild(footer);
    return wrapper;
}

// Blocks already given a badge that left the page's own text in place.
const BADGED = new WeakMap();

// A valid block held by one text node is replaced by its badge. Otherwise the
// page keeps its text and links, and the badge follows them.
function placeBadge(block, result) {
    const { first, last, offset, raw } = block;
    // The page may have changed while the signature was checked.
    if (!first.parentNode || !last.parentNode) return;
    const wrapper = buildBadge(result);
    const checked = result.state !== VERIFICATION_STATES.INVALID && result.state !== VERIFICATION_STATES.UNREAD;
    if (first === last && checked) {
        if (first.data.substr(offset, raw.length) !== raw) return;
        const middle = first.splitText(offset);
        middle.splitText(raw.length);
        middle.parentNode.insertBefore(wrapper, middle);
        middle.remove();
        return;
    }
    if (!BADGED.has(last)) BADGED.set(last, new Set());
    BADGED.get(last).add(raw);
    let after = last;
    while (INLINE_TAGS.includes(String(after.parentNode.tagName).toUpperCase())) after = after.parentNode;
    after.parentNode.insertBefore(wrapper, after.nextSibling);
}

// =============================================================================
// Message Handling
// =============================================================================

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
    if (message.action === 'copyToClipboard') {
        navigator.clipboard.writeText(message.text).then(() => {
            sendResponse({ success: true });
        }).catch((err) => {
            sendResponse({ success: false, error: err.message });
        });
        return true;
    }

    if (message.action === 'showNotification') {
        showNotification(message.message, message.type);
        sendResponse({ success: true });
        return true;
    }

    if (message.action === 'smartScan') {
        performSmartScan(message.selectedText);
        sendResponse({ success: true });
        return true;
    }
});

function showNotification(message, type = 'info') {
    const notification = document.createElement('div');
    const safeType = ['success', 'error', 'info'].includes(type) ? type : 'info';
    notification.className = `vouch-notification vouch-notification-${safeType}`;
    notification.style.cssText = `
    position: fixed;
    top: 20px;
    right: 20px;
    padding: 14px 24px;
    border-radius: 10px;
    background: ${safeType === 'success' ? '#10b981' : safeType === 'error' ? '#ef4444' : '#3b82f6'};
    color: white;
    font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif;
    font-size: 14px;
    font-weight: 500;
    box-shadow: 0 4px 16px rgba(0,0,0,0.2);
    z-index: 999999;
    display: flex;
    align-items: center;
    gap: 10px;
    animation: vouch-slide-in 0.3s ease;
  `;

    const logo = document.createElement('img');
    logo.src = VOUCH_LOGO_DATA_URI;
    logo.alt = 'Vouch';
    logo.style.cssText = 'width: 18px; height: 18px; border-radius: 3px;';
    const label = document.createElement('span');
    label.textContent = String(message);
    notification.appendChild(logo);
    notification.appendChild(label);

    document.body.appendChild(notification);

    setTimeout(() => {
        notification.style.animation = 'vouch-slide-out 0.3s ease';
        setTimeout(() => notification.remove(), 300);
    }, 3000);
}

// =============================================================================
// Main Scanner
// =============================================================================

let scanning = false;
let scanAgain = false;

async function scanPage() {
    // One scan at a time: a change during a scan starts another one after it.
    if (scanning) {
        scanAgain = true;
        return;
    }
    scanning = true;
    try {
        do {
            scanAgain = false;
            // Last block first, so the places of the earlier ones stay good.
            for (const block of findVouchBlocks().reverse()) {
                if (BADGED.has(block.last) && BADGED.get(block.last).has(block.raw)) continue;
                const parsed = parseVouchBlock(block.raw);
                if (!parsed) continue;
                placeBadge(block, await verifyVouchBlock(parsed));
            }
        } while (scanAgain);
    } finally {
        scanning = false;
    }
}

// Run on page load
if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', scanPage);
} else {
    scanPage();
}

// Watch for dynamic content
const observer = new MutationObserver((mutations) => {
    let shouldScan = false;
    for (const mutation of mutations) {
        if (mutation.type === 'childList' && mutation.addedNodes.length > 0) {
            for (const node of mutation.addedNodes) {
                if (node.nodeType === Node.ELEMENT_NODE || node.nodeType === Node.TEXT_NODE) {
                    if (node.textContent && /\[Signed\]|🔗/.test(node.textContent)) {
                        shouldScan = true;
                        break;
                    }
                }
            }
        }
        if (shouldScan) break;
    }

    if (shouldScan) {
        scanPage();
    }
});

observer.observe(document.body, { childList: true, subtree: true });

// Inject CSS for animations and Smart Scan highlighting
const style = document.createElement('style');
style.textContent = `
  @keyframes vouch-slide-in {
    from { transform: translateX(100%); opacity: 0; }
    to { transform: translateX(0); opacity: 1; }
  }
  @keyframes vouch-slide-out {
    from { transform: translateX(0); opacity: 1; }
    to { transform: translateX(100%); opacity: 0; }
  }
  
  /* Smart Scan Highlighting */
  .vouch-smart-scan-verified {
    background: linear-gradient(90deg, 
      rgba(34, 197, 94, 0.2) 0%, 
      rgba(34, 197, 94, 0.05) 100%) !important;
    border-left: 4px solid #22c55e !important;
    padding-left: 12px !important;
    position: relative;
    transition: all 0.3s ease;
  }
  
  .vouch-smart-scan-verified::before {
    content: "✅ Verified by Vouch";
    position: absolute;
    top: -24px;
    left: 0;
    font-size: 12px;
    color: #22c55e;
    font-weight: bold;
    background: white;
    padding: 2px 8px;
    border-radius: 4px;
    box-shadow: 0 2px 4px rgba(0,0,0,0.1);
  }
  
  .vouch-smart-scan-unverified {
    background: rgba(239, 68, 68, 0.1) !important;
    border-left: 4px solid #ef4444 !important;
    padding-left: 12px !important;
  }
  
  @keyframes vouch-pulse {
    0% { box-shadow: 0 0 0 0 rgba(34, 197, 94, 0.4); }
    70% { box-shadow: 0 0 0 10px rgba(34, 197, 94, 0); }
    100% { box-shadow: 0 0 0 0 rgba(34, 197, 94, 0); }
  }
  
  .vouch-smart-scan-verified {
    animation: vouch-pulse 2s ease-out;
  }
`;
document.head.appendChild(style);

// =============================================================================
// Smart Scan Implementation
// =============================================================================

/**
 * SHA-256 hash for text
 */
async function sha256Hash(text) {
    const encoder = new TextEncoder();
    const data = encoder.encode(text);
    const hashBuffer = await crypto.subtle.digest('SHA-256', data);
    const hashArray = Array.from(new Uint8Array(hashBuffer));
    return hashArray.map(b => b.toString(16).padStart(2, '0')).join('');
}

/**
 * Normalize text for consistent hashing
 */
function normalizeText(text) {
    return text
        .trim()
        .replace(/\s+/g, ' ')           // Collapse whitespace
        .replace(/[\u200B-\u200D\uFEFF]/g, ''); // Remove zero-width chars
}

/**
 * Get all text blocks from the page for scanning
 */
function getPageTextBlocks() {
    const blocks = [];
    const selectors = [
        'h1', 'h2', 'h3', 'h4',           // Headers
        'p',                               // Paragraphs
        'article', 'section',              // Semantic blocks
        '.post-content', '.article-body',  // Common content classes
        '[data-vouch-content]',            // Explicit Vouch marking
    ];

    for (const sel of selectors) {
        document.querySelectorAll(sel).forEach(el => {
            // Skip already processed or very short text
            if (el.classList.contains('vouch-processed') ||
                el.classList.contains('vouch-smart-scan-verified')) {
                return;
            }

            const text = el.innerText.trim();
            if (text.length > 5) {  // Skip very short text
                blocks.push({
                    element: el,
                    text: normalizeText(text),
                    originalText: text
                });
            }
        });
    }

    return blocks;
}

/**
 * Find verified signature blocks on the page
 */
function findVerifiedSignatures() {
    const signatures = [];
    const vouchBlocks = document.querySelectorAll('.vouch-block-verified');

    vouchBlocks.forEach(block => {
        // Try to extract the signed content from the block
        const contentEl = block.querySelector('div[style*="white-space: pre-wrap"]');
        if (contentEl) {
            const signedText = contentEl.textContent.trim();
            signatures.push({
                text: normalizeText(signedText),
                element: block,
                originalText: signedText
            });
        }
    });

    return signatures;
}

/**
 * Perform Smart Scan - finds and highlights verified content on the page
 */
async function performSmartScan(selectedText) {
    console.log('Vouch: Starting Smart Scan...');

    // 1. Find all verified signature blocks
    const signatures = findVerifiedSignatures();

    if (signatures.length === 0) {
        showNotification('No Vouch signatures found on this page.', 'info');
        return;
    }

    // 2. Get all text blocks on the page
    const textBlocks = getPageTextBlocks();

    // 3. Hash all signed content
    const signedHashes = new Map();
    for (const sig of signatures) {
        const hash = await sha256Hash(sig.text);
        signedHashes.set(hash, sig);
    }

    // 4. Scan page and find matches
    let matchCount = 0;

    for (const block of textBlocks) {
        const blockHash = await sha256Hash(block.text);

        if (signedHashes.has(blockHash)) {
            // EXACT MATCH FOUND!
            const sig = signedHashes.get(blockHash);
            block.element.classList.add('vouch-smart-scan-verified');
            matchCount++;

            console.log('Vouch: Smart Scan match found:', block.originalText.substring(0, 50) + '...');
        }
    }

    // 5. Show result
    if (matchCount > 0) {
        showNotification(`✅ Smart Scan: Found ${matchCount} verified content block(s)!`, 'success');
    } else {
        // Try to show hint from first signature
        if (signatures.length > 0) {
            const hint = signatures[0].originalText.substring(0, 40);
            showNotification(`⚠️ Signed content not found. Looking for: "${hint}..."`, 'info');
        } else {
            showNotification('No matching content found on page.', 'info');
        }
    }
}

console.log('Vouch: Content script loaded, scanning for blocks...');
