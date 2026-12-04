/**
 * Vouch Protocol - Popup Script
 * 
 * Manages the extension popup UI:
 * - Display user's identity (email, public key)
 * - Show Address Book (contacts)
 * - Allow deleting contacts to reset trust
 */

// =============================================================================
// Tab Navigation
// =============================================================================

document.querySelectorAll('.tab').forEach(tab => {
    tab.addEventListener('click', () => {
        // Update tab buttons
        document.querySelectorAll('.tab').forEach(t => t.classList.remove('active'));
        tab.classList.add('active');

        // Update tab panels
        const tabId = tab.dataset.tab;
        document.querySelectorAll('.tab-panel').forEach(p => p.classList.remove('active'));
        document.getElementById(tabId).classList.add('active');

        // Load data for the tab
        if (tabId === 'me') {
            loadIdentity();
        } else if (tabId === 'contacts') {
            loadContacts();
        }
    });
});

// =============================================================================
// Identity Tab
// =============================================================================

async function loadIdentity() {
    const loading = document.getElementById('loading');
    const content = document.getElementById('identity-content');

    loading.style.display = 'block';
    content.style.display = 'none';

    try {
        const response = await chrome.runtime.sendMessage({ action: 'getMyIdentity' });

        if (response.success) {
            document.getElementById('my-email').textContent = response.data.email;
            document.getElementById('my-fingerprint').textContent = response.data.fingerprint;
            document.getElementById('my-pubkey').textContent = response.data.publicKey;

            // Load saved display name
            const settings = await chrome.storage.local.get(['vouch_display_name']);
            if (settings.vouch_display_name) {
                document.getElementById('display-name').value = settings.vouch_display_name;
            }

            loading.style.display = 'none';
            content.style.display = 'block';
        } else {
            loading.textContent = `Error: ${response.error}`;
        }
    } catch (error) {
        loading.textContent = `Error: ${error.message}`;
    }
}

// Save settings button
document.getElementById('save-settings').addEventListener('click', async () => {
    const displayName = document.getElementById('display-name').value.trim();

    await chrome.storage.local.set({
        vouch_display_name: displayName || null,
        vouch_is_pro: displayName ? true : false,  // Auto-enable pro if name is set
    });

    // Bridge token: only sent when the box was filled in; kept in extension
    // storage by the background script, never exposed to a web page.
    const tokenBox = document.getElementById('bridge-token');
    if (tokenBox && tokenBox.value.trim()) {
        await chrome.runtime.sendMessage({ action: 'setBridgeToken', token: tokenBox.value });
        tokenBox.value = '';
        tokenBox.placeholder = 'Token saved (paste a new one to replace)';
    }

    const btn = document.getElementById('save-settings');
    btn.textContent = '✅ Saved!';
    setTimeout(() => {
        btn.textContent = '💾 Save Settings';
    }, 2000);
});

// Copy public key button
document.getElementById('copy-key').addEventListener('click', async () => {
    const pubkey = document.getElementById('my-pubkey').textContent;
    try {
        await navigator.clipboard.writeText(pubkey);
        const btn = document.getElementById('copy-key');
        btn.textContent = '✅ Copied!';
        setTimeout(() => {
            btn.textContent = '📋 Copy Public Key';
        }, 2000);
    } catch (error) {
        alert('Failed to copy: ' + error.message);
    }
});

// =============================================================================
// Contacts Tab
// =============================================================================

async function loadContacts() {
    const container = document.getElementById('contacts-list');
    container.innerHTML = '<div class="loading">Loading contacts...</div>';

    try {
        const response = await chrome.runtime.sendMessage({ action: 'getAddressBook' });

        if (response.success) {
            const contacts = response.data;
            const emails = Object.keys(contacts);

            if (emails.length === 0) {
                container.innerHTML = `
          <div class="empty-state">
            <div class="empty-state-icon">📭</div>
            <div class="empty-state-text">
              No trusted contacts yet.<br>
              Use "Trust this key" on a signed block you recognise.
            </div>
          </div>
        `;
                return;
            }

            container.innerHTML = '';

            for (const email of emails.sort()) {
                const contact = contacts[email];
                const item = document.createElement('div');
                item.className = 'contact-item';
                item.innerHTML = `
          <div class="contact-info">
            <div class="contact-email">${escapeHtml(email)}</div>
            <div class="contact-key">Key: ${escapeHtml(String(contact.publicKey).substring(0, 20))}...${contact.origin ? ' (trusted on ' + escapeHtml(String(contact.origin)) + ')' : ''}</div>
          </div>
          <button class="contact-delete" data-email="${escapeHtml(email)}" title="Remove contact">🗑️</button>
        `;
                container.appendChild(item);
            }

            // Add delete handlers
            container.querySelectorAll('.contact-delete').forEach(btn => {
                btn.addEventListener('click', async () => {
                    const email = btn.dataset.email;
                    if (confirm(`Remove ${email} from contacts? This will reset trust and they will appear as "New Identity" again.`)) {
                        await chrome.runtime.sendMessage({ action: 'removeContact', email });
                        loadContacts(); // Reload
                    }
                });
            });
        } else {
            container.innerHTML = `<div class="loading">Error loading contacts</div>`;
        }
    } catch (error) {
        container.innerHTML = `<div class="loading">Error: ${escapeHtml(error.message)}</div>`;
    }
}

// =============================================================================
// Warnings for the current page
// =============================================================================

// A signed block on this page used a key that differs from the key you trusted
// for its email. The page shows such a block as "not verified"; the details are
// shown here only, where the page cannot read them.
async function loadPageConflicts() {
    const box = document.getElementById('page-warnings');
    if (!box) return;
    box.textContent = '';
    try {
        const [tab] = await chrome.tabs.query({ active: true, currentWindow: true });
        if (!tab || typeof tab.id !== 'number') return;
        const response = await chrome.runtime.sendMessage({ action: 'getPageConflicts', tabId: tab.id });
        const conflicts = response && response.success ? response.data : [];
        for (const c of conflicts) {
            const item = document.createElement('div');
            item.className = 'page-warning';
            item.textContent = 'Warning: a block on this page is signed as ' + c.email +
                ' with a different key from the one you trusted. This could be impersonation. Saved key: ' +
                shortKey(c.savedKey) + (c.savedOrigin ? ' (trusted on ' + c.savedOrigin + ')' : '') +
                '. Key on this page: ' + shortKey(c.blockKey) +
                '. Remove the saved contact only if you know the key really changed.';
            box.appendChild(item);
        }
        box.style.display = conflicts.length ? 'block' : 'none';
    } catch (error) {
        box.style.display = 'none';
    }
}

function shortKey(key) {
    const k = String(key || '');
    return k.length > 24 ? k.substring(0, 12) + '...' + k.substring(k.length - 8) : k;
}

// =============================================================================
// Helpers
// =============================================================================

function escapeHtml(text) {
    const div = document.createElement('div');
    div.textContent = text;
    return div.innerHTML;
}

// =============================================================================
// Initialize
// =============================================================================

document.addEventListener('DOMContentLoaded', loadIdentity);
document.addEventListener('DOMContentLoaded', loadPageConflicts);
