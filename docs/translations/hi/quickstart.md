# Python क्विकस्टार्ट

> यह पृष्ठ Help guides के [Python quickstart](https://vouch-protocol.org/help/#quickstart-python) का हिंदी अनुवाद है।

pip से इंस्टॉल करें, और लगभग पाँच मिनट में अपनी ही मशीन पर एक क्रेडेंशियल साइन करके जाँच लें।

यह गाइड आपको शुरुआत शून्य से करके Python में साइन और जाँचा हुआ क्रेडेंशियल तक ले जाती है। इसे तब पढ़ें जब आप कुछ भी ऑनलाइन डालने से पहले Vouch Protocol को अपने लैपटॉप पर आज़माना चाहते हैं।

## इंस्टॉल

```bash
# Linux and macOS: one line (on Windows, use pip below)
curl -fsSL https://vouch-protocol.org/install.sh | sh

# Or with pip on any platform
pip install vouch-protocol
```

पोस्ट-क्वांटम साइनिंग पैकेज में पहले से शामिल है। एक पोस्ट-क्वांटम क्रेडेंशियल दो प्रमाण रखता है — एक `eddsa-jcs-2022` प्रमाण और एक `mldsa44-jcs-2024` प्रमाण — और इसके लिए अलग से कुछ भी इंस्टॉल नहीं करना पड़ता।

पैकेज में Vouch Protocol का Rust core पहले से बना हुआ आता है। इसलिए साइनर, वेरिफ़ायर और डेलिगेशन की जाँचें हर दूसरे SDK की तरह वही उत्तर देती हैं।

pip आपके प्लेटफ़ॉर्म के लिए एक पहले से बनी wheel चुन लेता है (एक ही wheel Python 3.9 और उसके बाद के सभी संस्करणों तक काम करती है), इसलिए आपको कंपाइलर की ज़रूरत नहीं है। जिस प्लेटफ़ॉर्म के लिए पहले से बनी wheel नहीं है, वहाँ pip सोर्स से बिल्ड करता है, और उसके लिए एक Rust toolchain (https://rustup.rs) चाहिए। किसी checkout से editable इंस्टॉल — `pip install -e ".[dev]"` — को भी यही चाहिए।

अभी कोड लिखने के लिए तैयार नहीं हैं? दो शॉर्टकट:

- कोई आर्ग्युमेंट दिए बिना `vouch` चलाएँ — एक छोटा मेन्यू मिलेगा: अपने git commits साइन करें, या एक एजेंट पहचान बनाएँ।
- सुझाए गए डिफ़ॉल्ट के साथ एक ही कमांड में एजेंट सेट करने के लिए `vouch onboard --quick` चलाएँ। यह डिफ़ॉल्ट रूप से दोनों प्रमाणों से साइन करता है, और इससे लिखी गई `did.json` में पोस्ट-क्वांटम कुंजी (`#key-2`) सूचीबद्ध होती है। केवल Ed25519 चाहिए तो `--no-post-quantum` जोड़ें।

## चरण 1 - स्थानीय रूप से साइन और सत्यापित करना

अपनी ही मशीन पर शुरू करें। न कोई डोमेन, न कोई होस्टिंग, न कोई इंटरनेट। सब कुछ आपके Python process के अंदर चलता है:

```python
from vouch.keys import generate_identity
from vouch.signer import Signer
from vouch.verifier import Verifier

# Generate an in-memory identity. The "domain" string is just a label
# inside the DID; nothing is published anywhere yet.
identity = generate_identity(domain="localhost")

signer = Signer.from_keypair(identity)

# sign takes the intent directly (action, target, resource required).
signed = signer.sign(
    intent={
        "action": "submit_claim",
        "target": "claim:HC-001",
        "resource": "https://insurance.example.com/claims/HC-001",
    },
    valid_seconds=300,
)

# Pass the public key for this local check. In production the verifier
# finds the key in the issuer's DID document instead.
ok, passport = Verifier.verify(
    signed,
    public_key=identity.public_key_jwk,
    mldsa_public_key=signer.public_key_mldsa(),
)
assert ok
print("verified intent:", passport.intent)
```

इतने में पूरा round trip हो गया: एक कुंजी-युग्म (key pair), Data Integrity proof (`eddsa-jcs-2022`) के साथ साइन किया गया एक W3C Verifiable Credential, और उसकी जाँच। सब आपके ही process में — न कोई web server, न सार्वजनिक DNS, और न कोई .well-known path।

एक वेरिफ़ायर proof की जाँच किए बिना कभी "valid" नहीं कहता। अगर उसके पास कोई कुंजी नहीं है और वह कहीं कुंजी ढूँढ भी नहीं पाता, तो उत्तर `False` होता है। परिणाम यह भी बताता है कि क्यों: `outcome = Verifier.verify(signed)` चलाएँ, फिर `outcome.reason` पढ़ें (इस मामले में: "no key to check the signature with")।

एक वेरिफ़ायर हर क्रेडेंशियल को केवल एक बार स्वीकार करता है, ताकि कोई क्रेडेंशियल कॉपी करके दोबारा न भेज सके। वही क्रेडेंशियल दूसरी बार जाँचने पर `(False, None)` मिलता है, और कारण बताता है — "this credential was already used"। डेमो में एक ही क्रेडेंशियल दो बार जाँचना हो तो `replay_store=False` पास करें।

`sign` डिफ़ॉल्ट रूप से पोस्ट-क्वांटम प्रमाण भी जोड़ता है। ML-DSA `vouch-protocol` के अंदर के Rust कोर पर चलता है, इसलिए कुछ और इंस्टॉल नहीं करना पड़ता। क्रेडेंशियल दो प्रमाण रखता है, इसलिए वेरिफ़ायर को ML-DSA-44 कुंजी भी चाहिए। स्थानीय जाँच के लिए इसे Ed25519 कुंजी के साथ पास करें:

```python
signed = signer.sign(
    action="submit_claim",
    target="claim:HC-001",
    resource="https://insurance.example.com/claims/HC-001",
)
ok, passport = Verifier.verify(
    signed,
    public_key=identity.public_key_jwk,
    mldsa_public_key=signer.public_key_mldsa(),
)
```

प्रोडक्शन में did:web DID अपने DID Document में ML-DSA-44 कुंजी सूचीबद्ध रखता है, और वेरिफ़ायर उसे वहीं से ढूँढ लेता है। `vouch did-document` वही रूप लिखकर देता है।

## चरण 2 - जब आप प्रकाशित करने के लिए तैयार हों

अभी की स्थानीय कोशिश में एक ऐसा कुंजी-युग्म इस्तेमाल हुआ था जो केवल मेमोरी में रहता था। प्रोडक्शन के लिए अपने कंट्रोल वाले डोमेन पर एक सहेजी हुई पहचान बनाएँ, और उसी से साइन करें। इसके लिए CLI का उपयोग करें, क्योंकि जिस कुंजी से आप साइन करते हैं, वही कुंजी आपका DID Document सूचीबद्ध करता है:

```bash
vouch init --domain agent.example.com
vouch did-document --out did.json
```

1. पहला कमांड पहचान को आपके keystore (`~/.vouch/keys`) में सहेजता है। साथ ही वह वह पता भी तय कर देता है जहाँ से उसका DID Document सर्व किया जाना चाहिए।
2. दूसरा कमांड वह DID Document लिखता है। इसे `https://agent.example.com/.well-known/did.json` पर प्रकाशित करें, ताकि इंटरनेट पर कोई भी वेरिफ़ायर इसे ढूँढ सके।

फिर सहेजी हुई पहचान से साइन करें। `resolve_signer()` उसे आपके keystore में ढूँढ लेता है:

```python
from vouch.autosign import resolve_signer

signer = resolve_signer()  # the identity `vouch init` saved

signed = signer.sign(
    intent={
        "action": "submit_claim",
        "target": "claim:HC-001",
        "resource": "https://insurance.example.com/claims/HC-001",
    },
    valid_seconds=300,
)
```

अब वेरिफ़ायर को आपसे कुंजी थमाने की ज़रूरत नहीं है। वह कुंजी आपके प्रकाशित DID Document में ढूँढ लेता है:

```python
from vouch.verifier import Verifier

# Production: the verifier finds the key in https://agent.example.com/.well-known/did.json.
ok, passport = Verifier.verify(signed)
```

अगर आपने एक से ज़्यादा पहचानें सहेजी हैं, तो जिससे साइन करना है उसे `VOUCH_DID` में सेट करें।

`--domain` के बिना `vouch init` उसकी जगह एक `did:key` बनाता है। did:key अपनी public key खुद अपने भीतर रखता है, इसलिए आपको कुछ भी होस्ट नहीं करना पड़ता। उसमें सिर्फ़ पहली कुंजी (Ed25519) होती है। जाँचने वाले को आपकी दूसरी कुंजी (ML-DSA) भी चाहिए, जिसे `vouch whoami --mldsa-key` दिखाता है। दोनों कुंजियाँ मिलने पर वह बिना नेटवर्क के भी जाँच कर सकता है।

## अब आपके पास क्या है

- एक क्रेडेंशियल जिसे आपने साइन किया और जाँचा — पूरा काम Python के अंदर
- Data Integrity proof के साथ एक मानक Verifiable Credential, दूसरों को भेजने के लिए तैयार
- प्रोडक्शन तक पहुँचने का दो-कमांड रास्ता, जब आप एजेंट को सार्वजनिक इंटरनेट पर लाना चाहें

आगे: [पोस्ट-क्वांटम प्रोफ़ाइल से साइन करना](https://vouch-protocol.org/help/#hybrid-pq) या [डेलिगेशन चेन जोड़ना](https://vouch-protocol.org/help/#delegation-chains) आज़माएँ।

## सिर्फ़ वही इंस्टॉल करें जो आप उपयोग करते हैं

`pip install vouch-protocol` आपको साइनिंग, सत्यापन, डेलिगेशन, रिवोकेशन, guard engine और heartbeat runtime देता है। बाकी सब कुछ वैकल्पिक extras हैं, ताकि आप सिर्फ़ वही इंस्टॉल करें जो उपयोग करते हैं:

```bash
pip install "vouch-protocol[fastapi]"
pip install "vouch-protocol[langchain,mcp]"
```

हर प्रोफ़ाइल, सर्वर, guard adapter और फ़्रेमवर्क इंटीग्रेशन का अपने ही नाम का extra है:

| समूह | Extras |
|---|---|
| प्रोफ़ाइल | `robotics`, `pacing`, `budgets`, `reasoning`, `reputation`, `media`, `transport` |
| Guard adapters | `mcp`, `fastapi`, `hasura` |
| सर्वर | `mcp-signer`, `vitals`, `media-server` |
| नीति और संचालन | `yaml` (YAML में लिखी गई नीति फ़ाइलें), `redis` (replicas के बीच साझा replay store), `metrics`, `tracing` (OpenTelemetry spans), `spiffe` (SPIFFE bridge) |
| फ़्रेमवर्क | `langchain`, `langgraph`, `crewai`, `autogen`, `openai`, `agent-framework`, `pydantic-ai`, `strands`, `llama-index`, `claude-agent-sdk`, `a2a`, `goose`, `mlflow`, `safetensors`, `n8n`, `adk`, `vertex`, `streamlit` |
| क्लाउड कुंजियाँ | `aws`, `gcp` |
| सब कुछ | `all` |

कोड में हर एक कहाँ मिलता है:

- प्रोफ़ाइल `vouch.profiles` के अंतर्गत
- सर्वर `vouch.servers` के अंतर्गत
- guard adapters `vouch.guard` के अंतर्गत
- फ़्रेमवर्क `vouch.integrations` के अंतर्गत

`import vouch` इनमें से कुछ भी लोड नहीं करता, इसलिए पैकेज छोटा और तेज़ रहता है। ज़्यादातर प्रोग्रामों को जिन नामों की ज़रूरत होती है, उन्हें आप सीधे `vouch` से import कर सकते हैं: `AgentIdentity`, `Signer`, `Verifier`, `sign`, `verify`, `sign_tools`, `delegate`, `grant_chain`, `Guard`, `Call`, `Decision`, `Policy`, `load_policy`, `StatusList`, `RevocationRegistry`, `HeartbeatSession`, `AuditTrail` और कुछ और भी। बाकी किसी भी चीज़ को उसके मॉड्यूल से import करें, जैसे `from vouch.crypto import jcs`।

जो framework पैकेज पहले अलग से इंस्टॉल होते थे, वे अब उन्हीं नामों के extras हैं। MCP signer `pip install vouch-mcp-signer` है, जो `pip install "vouch-protocol[mcp-signer]"` जैसा ही है।

कुछ extras को core पैकेज की तुलना में नया Python चाहिए:

- `tracing`, `spiffe`, `strands` और `claude-agent-sdk` को Python 3.10 या नया चाहिए।
- `agent-framework`, `pydantic-ai` और `llama-index` को Python 3.11 या नया चाहिए।

पुराने Python पर extra कुछ भी इंस्टॉल नहीं करता।

## Raspberry Pi

Vouch Protocol Raspberry Pi पर चलता है। दोनों तरह के Raspberry Pi OS के लिए पहले से बनी wheels उपलब्ध हैं, इसलिए आपको कंपाइलर की ज़रूरत नहीं है:

- **64-bit Raspberry Pi OS** (Pi 3, 4, 5 या Zero 2 W): pip Linux aarch64 wheel चुनता है।
- **32-bit Raspberry Pi OS** (Pi 2, 3, 4, 5 या Zero 2 W): pip Linux armv7 wheel चुनता है। Raspberry Pi OS पहले से ही pip को piwheels की ओर इशारा करता है, जहाँ Vouch Protocol की dependencies के 32-bit बिल्ड मिलते हैं।

Raspberry Pi OS Python पैकेजों को एक virtual environment में रखना चाहता है। पहले उसके अंदर pip अपग्रेड करें, ताकि उसे नए wheel के नाम पता चल जाएँ:

```bash
python3 -m venv ~/vouch-env
~/vouch-env/bin/pip install --upgrade pip
~/vouch-env/bin/pip install vouch-protocol
```

मूल Pi Zero, Pi Zero W और Pi 1 पुराने ARMv6 चिप का उपयोग करते हैं, और उनके लिए कोई पहले से बनी wheel नहीं है।

Raspberry Pi Pico एक microcontroller है — बिना operating system वाली एक छोटी-सी चिप। वह Python पैकेज नहीं चला सकता, लेकिन Rust core को सीधे चला सकता है: Microcontrollers गाइड देखें।
