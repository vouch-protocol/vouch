# Vouch Protocol - Microsoft Edge Add-ons Store Listing

## Extension Name
**Vouch Protocol - Sign & Verify Text**

## Short Description (132 chars max)
Sign text on any web page and check signed text. You choose which keys to trust.

## Detailed Description

Vouch Protocol: verifiable identity and signed permissions for AI agents, MCP tools and robots. See which agent did what, and who allowed it. An open standard with one core and SDKs for Python, TypeScript, Go, Rust, C++, .NET, Java and Swift.

### 🔐 Sign your words

Select text on a web page, right-click, and sign it. The signature shows:

- The text has not changed since it was signed
- Which key signed it
- The email address the signer's browser gave (anyone can claim any address, so trust a key only when you know whose it is)

To sign, your browser must be signed in to an account with an email address.

### 🎯 Good for

- LinkedIn posts
- Dev.to articles
- Forum comments
- Blog posts

### 🛡️ How it works

1. Sign: select text, right-click, "Sign with Vouch".
2. Share: paste the signed block anywhere.
3. Check: the extension checks signed blocks on the pages you open. On Gmail and some banking and sign-in pages it runs only after you sign text there.

### 🔑 Who you trust

You choose. Nobody is trusted until you press "Trust this key".

- 🔵 Not verified: a good signature from a key you have not trusted
- ✅ Verified: a key you trusted
- ⚠️ Warning in the extension's toolbar window: a different key from the one you trusted for that email address
- ❌ Invalid: the text or signature does not match
- ❔ Could not check: the signed record could not be read just now

### 🔒 Privacy

- Your private key is made on your computer and stays there.
- When you sign, four things are sent to https://api.vouch-protocol.com: the text you selected, the email address of the account your browser is signed in to, your public key and the signature.
- They are stored for 365 days. Anyone who has the short link (vch.sh/...) can read the text and your email address. So sign only text you are happy to share.
- To ask for one to be deleted sooner, email privacy@vouch-protocol.com.
- The block copied to your clipboard holds your display name and the short link. If you have not set a display name, your email address is used. If the service does not answer, the block holds the text, your email address, public key and signature instead.
- On web pages, the extension looks for signed blocks. This happens on your computer. When a block has a Vouch Protocol link (such as vch.sh/...), the extension asks api.vouch-protocol.com for that signature by its ID, without a click from you. It does not send the page's address or the page's text.
- The service runs on Cloudflare and sees your IP address, as any website does. To limit abuse, it keeps a scrambled (hashed) form of the address for about 2 hours after you sign.
- Kept in your browser: your keys, your display name, and the people you trust (email address, public key, the site where you trusted them, and when). Until you close the browser, it also keeps key warnings for your open tabs.
- The badge shows the signed text and the signer's email address inside the web page, so that website can see them.
- The extension has no ads and no analytics.

Open source: github.com/vouch-protocol/vouch

### 💻 Technical details

- Ed25519 signatures, written in Base64
- Keys made with the browser's WebCrypto, kept in the browser

---

**Part of the Vouch Protocol - The Open Standard for AI Agent Identity & Accountability**

## Category
Productivity

## Tags
- security
- cryptography
- digital signature
- verification
- identity

## Privacy Policy URL
https://vouch-protocol.org/privacy

## Support URL  
https://github.com/vouch-protocol/vouch/issues

## Website
https://vouch-protocol.org

---

## Edge Add-ons Submission Steps

1. Go to: https://partner.microsoft.com/en-us/dashboard/microsoftedge/overview
2. Sign in with Microsoft account
3. Click "Create new extension"
4. Upload `vouch-extension-edge-v1.0.0.zip`
5. Fill in the listing details from above
6. Add screenshots (same as Chrome)
7. Submit for review

Note: Edge review typically takes 1-3 business days.
