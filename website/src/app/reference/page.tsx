import type { Metadata } from 'next';
import Link from 'next/link';
import policyData from './_data/policy.json';
import cliData from './_data/cli.json';
import sidecarData from './_data/sidecar.json';
import refusalData from './_data/refusals.json';
import sdkData from './_data/sdks.json';
import type { CliData, PolicyData, RefusalData, SdkData, SidecarData } from './_components/types';
import { RefHero, releasedPackages, slug } from './_components/RefParts';
import ReferenceSearch, { type IndexEntry } from './ReferenceSearch';
import { REFUSAL_CODES } from './refusals/codes';

const policy = policyData as unknown as PolicyData;
const cli = cliData as unknown as CliData;
const sidecar = sidecarData as unknown as SidecarData;
const refusals = refusalData as unknown as RefusalData;
const sdks = sdkData as unknown as SdkData;

export const metadata: Metadata = {
    title: 'Developer reference',
    description:
        'The Vouch Protocol developer reference: every policy setting, command, sidecar route and refusal message, and the Python, TypeScript, Go, Rust, .NET, JVM and Swift APIs.',
};

/** The kind of an entry, with its "new in the next release" mark when it has one. */
function kindOf(kind: string, newIn?: string): string {
    return newIn ? `${kind} · new in the next release` : kind;
}

/** One searchable line per policy key, command, flag, route, code and reason. */
function buildIndex(): IndexEntry[] {
    const out: IndexEntry[] = [];
    for (const k of policy.keys) {
        out.push({ kind: kindOf('Policy key', k.newIn), title: k.pointer, text: k.description, href: `/reference/policy/#key-${slug(k.pointer)}` });
    }
    for (const c of cli.commands.filter((c) => !c.group)) {
        const href = `/reference/cli/#cmd-${slug(c.path)}`;
        out.push({ kind: kindOf('Command', c.newIn), title: `vouch ${c.path}`, text: c.summary, href });
        for (const o of c.options) {
            out.push({ kind: kindOf('Flag', o.newIn ?? c.newIn), title: `vouch ${c.path} ${o.name}`, text: o.help, href });
        }
    }
    for (const r of sidecar.routes) {
        out.push({ kind: 'Sidecar route', title: `${r.method} ${r.path}`, text: r.summary, href: `/reference/sidecar/#route-${slug(r.path)}` });
    }
    for (const c of REFUSAL_CODES) {
        out.push({ kind: kindOf('Refusal code', c.newIn), title: c.code, text: c.meaning, href: `/reference/refusals/#code-${slug(c.code)}` });
    }
    for (const g of refusals.groups) {
        for (const r of g.reasons) {
            out.push({ kind: kindOf('Refusal', r.newIn), title: r.reason, text: r.meaning, href: `/reference/refusals/#reason-${slug(r.reason)}` });
        }
    }
    return out;
}

export default function ReferencePage() {
    const commands = cli.commands.filter((c) => !c.group);
    const flags = commands.reduce((n, c) => n + c.options.length, 0);
    const reasons = refusals.groups.reduce((n, g) => n + g.reasons.length, 0);
    const members = sdks.languages.reduce((n, l) => n + l.memberCount, 0);
    // Every marked data file carries the same two numbers; the CLI's is used here.
    const released = cli.released;
    const sections = [
        { href: '/reference/policy/', title: 'Policy file', count: `${policy.keys.length} settings`, text: 'Every setting in vouch-policy.json: what it does, its default, the values it takes, an example, and the message you get when a value is wrong.' },
        { href: '/reference/cli/', title: 'Command line', count: `${commands.length} commands, ${flags} options`, text: 'Every vouch command, with its options, defaults and an example to copy.' },
        { href: '/reference/sidecar/', title: 'Sidecar HTTP API', count: `${sidecar.routes.length} routes`, text: 'Each route of the signing sidecar, with a curl command to try it, and the same list as an OpenAPI 3.1 file.' },
        { href: '/reference/refusals/', title: 'Refusal reasons', count: `${reasons} reasons`, text: 'Every message a guard, the policy rules or the verifier gives when it says no: what it means and how to fix it. Also the one-word codes a program can check for.' },
    ];
    const apis = [
        { href: '/reference/python/', title: 'Python', text: 'For pip install vouch-protocol. Every public module of the vouch package.' },
        { href: '/reference/typescript/', title: 'TypeScript', text: 'For npm install @vouch-protocol-official/sdk. Everything the SDK exports.' },
        { href: 'https://pkg.go.dev/github.com/vouch-protocol/vouch/go-sidecar', title: 'Go', text: 'The Go packages of the sidecar, on pkg.go.dev.' },
        { href: 'https://docs.rs/vouch-core', title: 'Rust', text: 'The vouch-core crate that every language calls, on docs.rs.' },
        { href: '/reference/sdks/', title: '.NET, JVM, Swift', text: `The three packages built on the same core: ${members} public methods and properties, each with its doc comment.` },
    ];
    return (
        <>
            <RefHero
                eyebrow="Developer reference"
                title="Look up any setting, flag, route, function or refusal."
                current="/reference/"
                lede={
                    <>
                        Every setting, command, route, function and refusal message, built from the code each time it
                        changes. It shows the next release.
                        {released && (
                            <>
                                {' '}
                                Anything marked &quot;new in the next release&quot; is not in {releasedPackages(released)}.
                            </>
                        )}{' '}
                        Search it all below, or open a section. New to Vouch Protocol? Start with the{' '}
                        <Link href="/help/" className="prose-link">guides</Link>, then come back here for the details.
                    </>
                }
            />
            <section className="border-b border-rule">
                <div className="container-wide py-12">
                    <ReferenceSearch entries={buildIndex()} />
                </div>
            </section>
            <section className="border-b border-rule">
                <div className="container-wide py-14">
                    <div className="section-heading mb-8">
                        <span className="num">§ I</span>
                        <h2>Settings, commands and answers</h2>
                    </div>
                    <div className="grid md:grid-cols-2 gap-10">
                        {sections.map((s) => (
                            <Link key={s.href} href={s.href} className="feature-card no-underline block group">
                                <div className="eyebrow-faint mb-2">{s.count}</div>
                                <div className="font-serif font-semibold text-[1.35rem] text-ink group-hover:text-burgundy">{s.title}</div>
                                <p className="text-ink-soft mt-2 leading-relaxed">{s.text}</p>
                            </Link>
                        ))}
                    </div>
                </div>
            </section>
            <section>
                <div className="container-wide py-14">
                    <div className="section-heading mb-8">
                        <span className="num">§ II</span>
                        <h2>APIs by language</h2>
                    </div>
                    <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-10">
                        {apis.map((a) => (
                            <a key={a.href} href={a.href} className="feature-card no-underline block group">
                                <div className="font-serif font-semibold text-[1.25rem] text-ink group-hover:text-burgundy">{a.title}</div>
                                <p className="text-ink-soft mt-2 leading-relaxed">{a.text}</p>
                            </a>
                        ))}
                    </div>
                </div>
            </section>
        </>
    );
}
