# ✍️ Signing Your Content with Vouch Protocol

A guide for researchers, bloggers, and authors who want to cryptographically sign their content.

---

## Why Sign Your Content?

When you sign your content:
- **Readers can verify** it hasn't been tampered with
- **You prove authorship** with cryptographic certainty
- **AI can't fake it** - only you have your private key

---

## Method 1: Browser Extension (Easiest)

### Step 1: Install the Extension

1. Visit the [Chrome Web Store](https://chrome.google.com/webstore) (or Edge Add-ons)
2. Search for "**Vouch Protocol**"
3. Click "**Add to Chrome**"

### Step 2: Sign Your Content

1. **Write your article** in any editor or directly on your blog
2. **Select the text** you want to sign (highlight it)
3. **Right-click** → Choose "**✍️ Sign with Vouch**"
4. The signed block is now **in your clipboard**

### Step 3: Paste Into Your Article

Add the signed block at the end of your article:

```json
[Signed]
Your article content here...

---
By: your.email@example.com 🔗 https://v.vouch-protocol.com/abc123
```

That's it! Readers with the extension will see a ✅ badge. Readers without it can click the link to verify.

---

## Method 2: Command Line (For Developers)

```bash
# Install Vouch
pip install vouch-protocol

# Initialize your identity (one-time): a did:key, nothing to host
vouch init

# Or, instead of the line above, tie it to your own domain and host the DID document it prints
vouch init --domain example.org
vouch did-document --out did.json

# Sign a file: the credential names the file and carries its SHA-256 hash
vouch sign --json "{\"action\":\"publish\",\"target\":\"article.txt\",\"resource\":\"sha256:$(sha256sum article.txt | cut -d' ' -f1)\"}" > article.sig.json

# Anyone can check the credential, and the hash shows which text it covers
vouch verify article.sig.json
```

On macOS, use `shasum -a 256` where the command says `sha256sum`. To check that a copy of the file is unchanged, hash it again and compare it with the `resource` in the credential.

---

## How Verification Works

### For Readers WITH the Extension:
- ✅ Green checkmark appears next to verified content
- ⚠️ Warning if content was modified
- 🔵 Blue badge for new/unknown signers

### For Readers WITHOUT the Extension:
- Click the verification link (e.g., `v.vouch-protocol.com/abc123`)
- See the verification page showing:
 - Signer identity
 - Timestamp
 - Content hash

---

## FAQ

**Q: Do I need to create an account?**
A: No! The extension generates a local keypair. No signup required.

**Q: Is my private key secure?**
A: Yes. It never leaves your device. Only the public key and signatures are shared.

**Q: What if I lose my key?**
A: Generate a new one. Old signatures remain valid (they were signed with the old key).

**Q: Can I sign PDFs?**
A: Currently text only. PDF support is coming soon.

---

## Get Started

1. [Install the Browser Extension](https://chrome.google.com/webstore)
2. [Read the Technical Papers](/docs/disclosures/)
3. [Join the Community](https://github.com/vouch-protocol/vouch)

---

## Signing AI Agent Actions (v1.0)

If you are signing autonomous AI agent actions (not human content), use
the v1.0 VC + Data Integrity API instead:

```python
from vouch import Signer

signer = Signer(private_key=key, did='did:web:agent.example.com')
credential = signer.sign(intent={
  'action': 'submit_claim',
  'target': 'claim:42',
  'resource': 'https://payer.example.com/api/claims/42',
})
```

For the full agent-identity guide, see
[The Vouch Protocol: A Comprehensive Guide](./vouch_guide.md) and the
[Specification](https://vouch-protocol.com/specs/SPEC/).
