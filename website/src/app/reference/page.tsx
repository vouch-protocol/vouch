import type { Metadata } from 'next';
import Link from 'next/link';
import policyData from './_data/policy.json';
import cliData from './_data/cli.json';
import sidecarData from './_data/sidecar.json';
import refusalData from './_data/refusals.json';
import sdkData from './_data/sdks.json';
import type { CliData, PolicyData, RefusalData, SdkData, SidecarData } from './_components/types';
import { RefHero, slug } from './_components/RefParts';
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
        'The complete Vouch Protocol developer reference: every policy key, command-line flag, sidecar route and refusal reason, and the Python, TypeScript, Go, Rust, .NET, JVM and Swift APIs.',
};

/** One searchable line per policy key, command, flag, route, code and reason. */
function buildIndex(): IndexEntry[] {
    const out: IndexEntry[] = [];
    for (const k of policy.keys) {
        out.push({ kind: 'Policy key', title: k.pointer, text: k.description, href: `/reference/policy/#key-${slug(k.pointer)}` });
    }
    for (const c of cli.commands.filter((c) => !c.group)) {
        const href = `/reference/cli/#cmd-${slug(c.path)}`;
        out.push({ kind: 'Command', title: `vouch ${c.path}`, text: c.summary, href });
        for (const o of c.options) {
            out.push({ kind: 'Flag', title: `vouch ${c.path} ${o.name}`, text: o.help, href });
        }
    }
    for (const r of sidecar.routes) {
        out.push({ kind: 'Sidecar route', title: `${r.method} ${r.path}`, text: r.summary, href: `/reference/sidecar/#route-${slug(r.path)}` });
    }
    for (const c of REFUSAL_CODES) {
        out.push({ kind: 'Refusal code', title: c.code, text: c.meaning, href: `/reference/refusals/#code-${slug(c.code)}` });
    }
    for (const g of refusals.groups) {
        for (const r of g.reasons) {
            out.push({ kind: 'Refusal', title: r.reason, text: r.meaning, href: `/reference/refusals/#reason-${slug(r.reason)}` });
        }
    }
    return out;
}

export default function ReferencePage() {
    const commands = cli.commands.filter((c) => !c.group);
    const flags = commands.reduce((n, c) => n + c.options.length, 0);
    const reasons = refusals.groups.reduce((n, g) => n + g.reasons.length, 0);
    const members = sdks.languages.reduce((n, l) => n + l.memberCount, 0);
    const sections = [
        { href: '/reference/policy/', title: 'Policy file', count: `${policy.keys.length} keys`, text: 'Every key of vouch-policy.json: type, default, allowed values, an example and the refusal when it is wrong.' },
        { href: '/reference/cli/', title: 'Command line', count: `${commands.length} commands, ${flags} flags`, text: 'Every vouch command and flag, with usage, defaults and examples you can paste.' },
        { href: '/reference/sidecar/', title: 'Sidecar HTTP API', count: `${sidecar.routes.length} routes`, text: 'The signing sidecar\'s routes, with a curl command for each and an OpenAPI 3.1 document.' },
        { href: '/reference/refusals/', title: 'Refusal reasons', count: `${reasons} reasons`, text: 'Every fixed reason a guard, the rules or the verifier gives, what it means and how to fix it. Also the fixed codes a program can match on.' },
    ];
    const apis = [
        { href: '/reference/python/', title: 'Python', text: 'pip install vouch-protocol: the vouch package and every public module.' },
        { href: '/reference/typescript/', title: 'TypeScript', text: 'npm install @vouch-protocol-official/sdk: every export of the SDK.' },
        { href: 'https://pkg.go.dev/github.com/vouch-protocol/vouch/go-sidecar', title: 'Go', text: 'The sidecar module\'s Go packages, on pkg.go.dev.' },
        { href: 'https://docs.rs/vouch-core', title: 'Rust', text: 'The vouch-core crate every language calls, on docs.rs.' },
        { href: '/reference/sdks/', title: '.NET, JVM, Swift', text: `The wrapper packages: ${members} public members with their doc comments.` },
    ];
    return (
        <>
            <RefHero
                eyebrow="Developer reference"
                title="Look up any setting, flag, route, function or refusal."
                current="/reference/"
                lede={
                    <>
                        Everything here is generated from the code itself, so it matches the release you install. Search
                        it all at once below, or open a section. New to Vouch Protocol? Start with the{' '}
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
