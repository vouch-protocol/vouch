import Link from 'next/link';
import type { Metadata } from 'next';

export const metadata: Metadata = {
    title: 'Privacy',
    description:
        'What Vouch Protocol logs, what it does not, and what you can do about it. Plain English. No dark patterns.',
};

export default function PrivacyPage() {
    return (
        <main className="min-h-screen bg-parchment text-ink">
            <div className="max-w-prose mx-auto px-6 py-16 md:py-24 leading-relaxed">
                <p className="eyebrow text-burgundy mb-3">Plain English</p>
                <h1 className="font-serif text-[2.2rem] md:text-[2.6rem] leading-tight tracking-tight mb-4">
                    Privacy
                </h1>
                <p className="font-serif italic text-ink-soft text-[1.05rem] mb-10">
                    What we collect, why, for how long, and what you can do about it. If anything below is unclear,
                    email{' '}
                    <a className="text-burgundy" href="mailto:privacy@vouch-protocol.org">privacy@vouch-protocol.org</a>.
                </p>

                <Section title="What we run">
                    <p>
                        Vouch Protocol&trade; is an open-source specification and reference implementation. The
                        software is Apache 2.0; the protocol is W3C-track. When you visit vouch-protocol.org, you&apos;re
                        looking at our marketing and documentation surface plus an AI assistant. This page
                        covers five things that collect data:
                    </p>
                    <ul>
                        <li><strong>The website itself</strong> (static pages): uses Google Analytics and Cloudflare Web Analytics to measure visits. Google Analytics sets cookies in your browser. Cloudflare Web Analytics does not. Details are just below this list.</li>
                        <li><strong>The Vouch Protocol AI Assistant chat</strong> (the panel at <code>/ask</code> and the floating widget): logs as described below.</li>
                        <li><strong>The AI email assistant</strong> (replies to <code>ask@vouch-protocol.org</code>): processes your message via Gemini and replies via Resend.</li>
                        <li><strong>The browser extension</strong> (Chrome and Edge): sends data when you sign text, and when it checks a short link on a page.</li>
                        <li><strong>The short-link service</strong> (<code>vch.sh</code> and <code>api.vouch-protocol.com</code>): stores what was signed, so that others can check it.</li>
                    </ul>
                    <p>
                        Google Analytics loads on every page of the website. It sets two first-party cookies
                        (<code>_ga</code> and one whose name starts with <code>_ga_</code>), each lasting up to two
                        years, so that a returning browser is counted as the same visitor. Through it, Google
                        receives the pages you view, the page that referred you, your browser, device and
                        language, basic interactions such as scrolling and clicks on outbound links, and an
                        approximate location (city, region, country) that Google derives from your IP address.
                    </p>
                    <p>
                        Cloudflare, which sits in front of the website, adds its Web Analytics script to every
                        page. It sets no cookies and stores nothing in your browser. When a page finishes
                        loading, and again when you leave it, the script reports the address of the page, the
                        page that referred you, how long the page took to load, and your browser, operating
                        system and device type. Cloudflare works out your country from your IP address.
                    </p>
                    <p>
                        We use these numbers to see which pages people read, how fast they load, and where the
                        site needs work. We do not send either service your name, your email address, or
                        anything you type into the chat. If you would rather not be counted, most content
                        blockers stop both, and{' '}
                        <a className="text-burgundy" href="https://tools.google.com/dlpage/gaoptout">Google&apos;s opt-out browser add-on</a>{' '}
                        stops Google Analytics. Every page works the same without them.
                    </p>
                </Section>

                <Section title="What the Vouch Protocol AI Assistant logs">
                    <p>
                        Every conversation with the Vouch Protocol AI Assistant is logged. Each row contains:
                    </p>
                    <ul>
                        <li>Your question text and the AI assistant&apos;s reply text</li>
                        <li>A timestamp (UTC, second precision)</li>
                        <li>The retrieval sources we used to answer</li>
                        <li>Your IP address, <strong>truncated to /24 (IPv4) or /48 (IPv6)</strong>, so we keep coarse geography but lose the last octet that identifies an individual subscriber</li>
                        <li>A two-letter country code (we get this from our upstream proxy)</li>
                        <li>Your browser&apos;s User-Agent string, truncated to 240 characters</li>
                        <li>Your feedback rating (▲ / ▼) and optional comment, if you provide one</li>
                    </ul>
                    <p>
                        We do not log: cookies, session tokens, authentication bearers, account identifiers, full IP
                        addresses, fingerprints derived from beyond the listed fields, or anything we don&apos;t list above.
                    </p>
                </Section>

                <Section title="Why we log it">
                    <p>
                        The single purpose is <strong>quality improvement</strong>: finding questions we answer
                        poorly, mis-cited sources, prompts that confuse the AI assistant. The IP-truncation + country
                        code lets us tell <em>roughly</em> where confusion originates (a regulated industry in
                        country X, a developer community in country Y) without identifying individuals. We do not
                        sell this data, share it with third parties, or use it for advertising. We do not have ads.
                    </p>
                </Section>

                <Section title="What the AI email assistant logs">
                    <p>
                        Email replies to <code>ask@vouch-protocol.org</code> go through Cloudflare Email Routing &rarr;
                        a Cloudflare Worker &rarr; Gemini &rarr; Resend. The Worker keeps minimal logs: the inbound
                        address, the response code from Gemini and Resend, the timestamp. The full email body is
                        not persisted by us; it&apos;s passed in-memory to Gemini for response generation and to
                        Resend for delivery, both of which apply their own retention policies.
                    </p>
                    <p>
                        A copy of every inbound email is forwarded to <code>ram@vouch-protocol.org</code> for the
                        maintainer&apos;s visibility, so we can spot misclassified questions and improve.
                    </p>
                </Section>

                <Section title="What the browser extension and short links send and keep">
                    <p>
                        When you sign text with the browser extension, four things are sent to{' '}
                        <code>api.vouch-protocol.com</code>: the text you selected, the email address of the account
                        your browser is signed in to, your public key and the signature. The service stores them
                        with the date, the end date and a short fingerprint of your key, so that others can check
                        the signature.
                    </p>
                    <p>
                        Anyone who has the short link (<code>vch.sh/&lt;id&gt;</code>) can read the text and your
                        email address. So sign only text you are happy to share. It is kept for 365 days.
                    </p>
                    <p>
                        On web pages, the extension looks for signed blocks. This happens on your computer. When a
                        block has a Vouch Protocol link (such as <code>vch.sh/&lt;id&gt;</code>), the extension asks{' '}
                        <code>api.vouch-protocol.com</code> for that signature by its ID, without a click from you. It
                        does not send the page&apos;s address or the page&apos;s text. On Gmail and some
                        banking and sign-in pages it runs only after you sign text there.
                    </p>
                    <p>
                        The service runs on Cloudflare and sees your IP address, as any website does. To limit abuse,
                        it keeps a scrambled (hashed) form of the address for about 2 hours after you sign or register
                        a paper.
                    </p>
                    <p>
                        The service can also register a paper. It stores the paper&apos;s fingerprint (SHA-256), the
                        author and signer names, and the title and signature if given. Anyone with the link can read
                        these. Paper records have no end date.
                    </p>
                    <p>
                        Your private key stays on your computer. Your browser also keeps your keys, your display
                        name and the people you trust (email address, public key, the site where you trusted them,
                        and when). Until you close it, it keeps key warnings for your open tabs. The badge shows
                        the signed text and the signer&apos;s email address inside the web page, so that website can see
                        them. The extension has no ads and no analytics.
                    </p>
                    <p>
                        To ask for a signature or a paper record to be deleted, email{' '}
                        <a className="text-burgundy" href="mailto:privacy@vouch-protocol.org">privacy@vouch-protocol.org</a>.
                    </p>
                </Section>

                <Section title="Third parties that touch your data">
                    <ul>
                        <li><strong>Google (Gemini API)</strong>: processes your question to generate a reply. Subject to <a className="text-burgundy" href="https://ai.google.dev/gemini-api/terms">Gemini API terms</a>. We use the free tier; queries may be used by Google to improve their models per Google&apos;s policy.</li>
                        <li><strong>Google (Analytics)</strong>: measures visits to the website, as described under &quot;What we run&quot;. Subject to <a className="text-burgundy" href="https://policies.google.com/privacy">Google&apos;s privacy policy</a>. Google explains how it uses data from sites that use its services at <a className="text-burgundy" href="https://policies.google.com/technologies/partner-sites">policies.google.com/technologies/partner-sites</a>.</li>
                        <li><strong>Cloudflare</strong>: routes traffic, runs the email worker and the short-link service, stores its records, terminates TLS, and measures page views and loading speed through Web Analytics, as described under &quot;What we run&quot;. Subject to <a className="text-burgundy" href="https://www.cloudflare.com/privacypolicy/">Cloudflare&apos;s privacy policy</a>.</li>
                        <li><strong>Fly.io</strong>: hosts the Vouch Protocol AI Assistant backend in Mumbai. Standard Fly data-handling.</li>
                        <li><strong>Resend</strong>: sends email replies. Subject to <a className="text-burgundy" href="https://resend.com/legal/privacy-policy">Resend privacy policy</a>.</li>
                        <li><strong>GitHub Pages</strong>: serves the static parts of this website.</li>
                    </ul>
                </Section>

                <Section title="How long we keep things">
                    <ul>
                        <li>Chat interaction logs: indefinitely while we are actively maintaining the AI assistant; we will purge logs older than 24 months on a rolling basis once the protocol stabilises</li>
                        <li>Email worker logs: 30 days, then Cloudflare expires them</li>
                        <li>Signatures behind short links (<code>vch.sh/&lt;id&gt;</code>): 365 days for every new one</li>
                        <li>Paper records: no end date</li>
                        <li>Hashed IP address used to limit signing and registering: about 2 hours</li>
                    </ul>
                </Section>

                <Section title="Your rights">
                    <p>
                        You can:
                    </p>
                    <ul>
                        <li><strong>Request your data</strong>: email <a className="text-burgundy" href="mailto:privacy@vouch-protocol.org">privacy@vouch-protocol.org</a>. We can&apos;t look up a specific person without an identifier you provide, but if you tell us a session ID, IP prefix, or approximate timestamp, we can return what&apos;s in our logs.</li>
                        <li><strong>Request deletion</strong>: same address. We delete on next request and confirm.</li>
                        <li><strong>Skip the chat</strong>: every page on this site reads fine without it. The chat is optional.</li>
                        <li><strong>Verify our claims</strong>: the source code is at <a className="text-burgundy" href="https://github.com/vouch-protocol/vouch">github.com/vouch-protocol/vouch</a>. The logging logic is in <code>website-agent/backend/vouch_agent/interactions.py</code>, the short-link service in <code>cloudflare-worker/src/worker.js</code> and the extension in <code>browser-extension/</code>. All are open for inspection.</li>
                    </ul>
                </Section>

                <Section title="Children">
                    <p>
                        Vouch Protocol is a technical specification for developers and AI agent operators. We do not
                        target the service at children under 16 and do not knowingly collect data from them. If you
                        believe a child has used the service, email <a className="text-burgundy" href="mailto:privacy@vouch-protocol.org">privacy@vouch-protocol.org</a>{' '}
                        and we will delete their logs.
                    </p>
                </Section>

                <Section title="Jurisdiction">
                    <p>
                        The maintainer is based in India. Data is processed in:
                        Mumbai (Fly.io), Cloudflare&apos;s global network (Workers, KV), the EU/US (Resend), and Google&apos;s
                        US infrastructure (Gemini). If you&apos;re in the EU, the GDPR rights summarised above apply; see also{' '}
                        <Link className="text-burgundy" href="/compliance/">our GDPR mapping</Link> for how the protocol
                        layer addresses specific articles.
                    </p>
                </Section>

                <Section title="Changes">
                    <p>
                        We&apos;ll update this page when our practices change. For material changes, we&apos;ll also
                        publish a note in the blog and (if you&apos;ve given us your email) drop you a line. Last
                        substantive update: 2026-12-31.
                    </p>
                </Section>

                <footer className="mt-12 pt-6 border-t border-rule text-[0.85rem] text-ink-faint">
                    Questions? <a className="text-burgundy" href="mailto:privacy@vouch-protocol.org">privacy@vouch-protocol.org</a>{' '}
                    or open an issue at{' '}
                    <a className="text-burgundy" href="https://github.com/vouch-protocol/vouch/issues">github.com/vouch-protocol/vouch/issues</a>.
                </footer>
            </div>
        </main>
    );
}

function Section({ title, children }: { title: string; children: React.ReactNode }) {
    return (
        <section className="my-8 space-y-3">
            <h2 className="font-serif text-[1.4rem] font-semibold tracking-tight mb-2">{title}</h2>
            <div className="prose prose-stone text-ink leading-relaxed [&_a]:no-underline [&_a]:border-b [&_a]:border-current [&_ul]:list-disc [&_ul]:pl-5 [&_ul]:space-y-1 [&_code]:font-mono [&_code]:text-[0.88em] [&_code]:bg-parchment-warm [&_code]:px-1 [&_code]:py-0.5 [&_code]:rounded-sm">
                {children}
            </div>
        </section>
    );
}
