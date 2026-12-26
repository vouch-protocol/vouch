'use client';

import React, { useMemo } from 'react';
import CodeBlock from '@/components/CodeBlock';
import RefShell, { matches, useInitialQuery } from '../_components/RefShell';
import { Facts, Inline, NewBadge, slug } from '../_components/RefParts';
import type { SdkData } from '../_components/types';

const ELSEWHERE = [
    {
        name: 'Go',
        text: 'The Go packages of the sidecar module, on pkg.go.dev.',
        href: 'https://pkg.go.dev/github.com/vouch-protocol/vouch/go-sidecar',
    },
    { name: 'Rust', text: 'The vouch-core crate every package calls, on docs.rs.', href: 'https://docs.rs/vouch-core' },
    { name: 'Python', text: 'The vouch package, every public module.', href: '/reference/python/' },
    { name: 'TypeScript', text: 'The @vouch-protocol-official/sdk package.', href: '/reference/typescript/' },
];

export default function SdksClient({ data }: { data: SdkData }) {
    const [query, setQuery] = useInitialQuery();
    const total = data.languages.reduce((n, l) => n + l.memberCount, 0);
    const languages = useMemo(
        () =>
            data.languages.map((lang) => ({
                ...lang,
                types: lang.types
                    .map((t) => ({
                        ...t,
                        members: t.members.filter((m) => matches(query, lang.name, t.name, m.signature, m.summary)),
                    }))
                    .filter((t) => t.members.length > 0 || (!query && t.summary)),
            })),
        [data.languages, query],
    );
    const shown = languages.reduce((n, l) => n + l.types.reduce((k, t) => k + t.members.length, 0), 0);
    const nav = [
        ...languages.map((l) => ({
            id: `lang-${l.id}`,
            title: l.name,
            items: l.types.map((t) => ({ id: `type-${l.id}-${slug(t.name)}`, title: t.name })),
        })),
        { id: 'elsewhere', title: 'Go, Rust, Python, TypeScript', items: [] },
    ];
    return (
        <RefShell label="members" nav={nav} query={query} onQuery={setQuery} shown={shown} total={total}>
            {languages.map((lang) => (
                <section key={lang.id} id={`lang-${lang.id}`} className="mb-16 scroll-mt-24">
                    <h2 className="font-serif font-semibold text-[1.7rem] tracking-tight mb-2 pb-3 border-b-2 border-ink">{lang.name}</h2>
                    <Facts
                        rows={[
                            ['Package', <a key="r" className="prose-link" href={lang.registry}>{lang.package}</a>],
                            ['Version', lang.version],
                            ['Source', <a key="s" className="prose-link" href={`https://github.com/vouch-protocol/vouch/tree/main/${lang.source}`}>{lang.source}</a>],
                        ]}
                    />
                    <CodeBlock code={lang.install} language="install" />
                    {lang.types.map((t) => (
                        <div key={t.name} id={`type-${lang.id}-${slug(t.name)}`} className="mt-10 scroll-mt-24">
                            <h3 className="font-mono text-[1.05rem] text-ink">
                                <span className="text-ink-faint mr-2">{t.kind}</span>
                                <span className="font-semibold">{t.name}</span>
                                <NewBadge version={t.newIn} />
                            </h3>
                            {t.summary && (
                                <p className="text-ink-soft leading-relaxed mt-2 mb-4 max-w-prose-wide whitespace-pre-line [overflow-wrap:anywhere]">
                                    <Inline text={t.summary} />
                                </p>
                            )}
                            <ul className="list-none space-y-3">
                                {t.members.map((m, i) => (
                                    <li key={`${m.signature}-${i}`} className="border-l-2 border-rule pl-4">
                                        <code className="block text-[0.82rem] break-words whitespace-pre-wrap">{m.signature}</code>
                                        {m.newIn && <NewBadge version={m.newIn} className="mt-1" />}
                                        {m.summary && (
                                            <p className="text-ink-soft text-[0.92rem] leading-relaxed mt-1 whitespace-pre-line [overflow-wrap:anywhere]">
                                                <Inline text={m.summary} />
                                            </p>
                                        )}
                                    </li>
                                ))}
                            </ul>
                        </div>
                    ))}
                </section>
            ))}
            {!query && (
                <section id="elsewhere" className="mb-16 scroll-mt-24">
                    <h2 className="font-serif font-semibold text-[1.7rem] tracking-tight mb-6 pb-3 border-b-2 border-ink">
                        Go, Rust, Python, TypeScript
                    </h2>
                    <div className="grid md:grid-cols-2 gap-8">
                        {ELSEWHERE.map((e) => (
                            <a key={e.name} href={e.href} className="feature-card no-underline block group">
                                <div className="font-serif font-semibold text-[1.2rem] text-ink group-hover:text-burgundy">{e.name}</div>
                                <p className="text-ink-soft mt-1">{e.text}</p>
                            </a>
                        ))}
                    </div>
                </section>
            )}
        </RefShell>
    );
}
