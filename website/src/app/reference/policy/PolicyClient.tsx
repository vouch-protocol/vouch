'use client';

import React, { useMemo } from 'react';
import CodeBlock from '@/components/CodeBlock';
import RefShell, { matches, useInitialQuery } from '../_components/RefShell';
import { Facts, Inline, NewBadge, slug } from '../_components/RefParts';
import type { PolicyData, PolicyKey } from '../_components/types';

function show(value: unknown): string {
    if (value === null) return 'null';
    return typeof value === 'string' ? JSON.stringify(value) : JSON.stringify(value);
}

function DefaultValue({ entry }: { entry: PolicyKey }) {
    if (entry.defaults) {
        return (
            <span className="space-x-3">
                {Object.entries(entry.defaults).map(([tier, value]) => (
                    <span key={tier}>
                        {tier}: <code>{show(value)}</code>
                    </span>
                ))}
            </span>
        );
    }
    if (entry.default === undefined) return null;
    if (entry.default === null && entry.key.endsWith('maxPendingPerHost')) {
        return (
            <span>
                <code>null</code> (half of network.workers, at least 1)
            </span>
        );
    }
    return <code>{show(entry.default)}</code>;
}

function KeyEntry({ entry }: { entry: PolicyKey }) {
    const depth = entry.pointer.split('/').length - 2;
    return (
        <article id={`key-${slug(entry.pointer)}`} className="mt-10 first:mt-0 scroll-mt-24">
            <h3 className="font-mono text-[1.02rem] text-ink break-all">
                <span className="text-ink-faint">{entry.pointer.split('/').slice(0, -1).join('.').replace(/^\./, '')}{depth > 0 ? '.' : ''}</span>
                <span className="font-semibold">{entry.pointer.split('/').slice(-1)[0]}</span>
                <NewBadge version={entry.newIn} />
            </h3>
            <p className="text-ink-soft leading-relaxed my-2 max-w-prose-wide">
                <Inline text={entry.description} />
            </p>
            <Facts
                rows={[
                    ['Type', entry.type],
                    ['Default', entry.default !== undefined || entry.defaults ? <DefaultValue entry={entry} /> : null],
                    ['Allowed', entry.allowed],
                    ['Pointer', <code key="p">{entry.pointer}</code>],
                ]}
            />
            {entry.snippet !== undefined && (
                <CodeBlock code={JSON.stringify(entry.snippet, null, 2)} language="vouch-policy.json" />
            )}
            {entry.refusals.length > 0 && (
                <div className="mt-3">
                    <div className="eyebrow-faint mb-2">When it is wrong</div>
                    <ul className="list-none space-y-1 text-[0.9rem]">
                        {entry.refusals.map((r) => (
                            <li key={r.message} className="text-ink-soft">
                                {r.value !== null && r.value !== undefined && (
                                    <>
                                        <code>{show(r.value)}</code>
                                        <span className="text-ink-faint"> gives </span>
                                    </>
                                )}
                                <code className="text-burgundy">{r.message}</code>
                            </li>
                        ))}
                    </ul>
                </div>
            )}
        </article>
    );
}

export default function PolicyClient({ data }: { data: PolicyData }) {
    const [query, setQuery] = useInitialQuery();
    const keys = useMemo(
        () => data.keys.filter((k) => matches(query, k.pointer, k.description, k.type, k.allowed, k.refusals, k.default)),
        [data.keys, query],
    );
    const top = ['version', 'target', 'description', '$schema'];
    const sections = [
        { name: 'top', title: 'Top level', description: 'The keys at the top of the file.' },
        ...data.sections.map((s) => ({ name: s.name, title: s.name, description: s.description })),
    ];
    const bySection = (name: string) =>
        keys.filter((k) => (name === 'top' ? top.includes(k.section) : k.section === name && !top.includes(k.section)));
    const nav = sections.map((s) => ({
        id: `section-${s.name}`,
        title: s.title,
        items: bySection(s.name)
            .filter((k) => k.pointer.split('/').length <= 3)
            .map((k) => ({ id: `key-${slug(k.pointer)}`, title: k.pointer.split('/').slice(-1)[0] })),
    }));
    nav.push({ id: 'formats', title: 'Value formats', items: [] });

    return (
        <RefShell label="policy keys" nav={nav} query={query} onQuery={setQuery} shown={keys.length} total={data.keys.length}>
            {sections.map((s) => {
                const entries = bySection(s.name);
                if (entries.length === 0) return null;
                return (
                    <section key={s.name} id={`section-${s.name}`} className="mb-16 scroll-mt-24">
                        <h2 className="font-serif font-semibold text-[1.7rem] tracking-tight mb-2 pb-3 border-b-2 border-ink">
                            {s.title === 'top' ? 'Top level' : s.title}
                        </h2>
                        <p className="text-ink-soft leading-relaxed mb-8 max-w-prose">
                            <Inline text={s.description} />
                        </p>
                        {entries.map((entry) => (
                            <KeyEntry key={entry.pointer} entry={entry} />
                        ))}
                    </section>
                );
            })}
            {!query && (
                <section id="formats" className="mb-16 scroll-mt-24">
                    <h2 className="font-serif font-semibold text-[1.7rem] tracking-tight mb-6 pb-3 border-b-2 border-ink">
                        Value formats
                    </h2>
                    <Facts rows={data.formats.map((f) => [f.name, <Inline key={f.name} text={f.description} />])} />
                    <p className="text-ink-soft leading-relaxed mt-6 max-w-prose">
                        The JSON Schema for the file is <code>{data.schemaId}</code> (in the repository at{' '}
                        <a className="prose-link" href="https://github.com/vouch-protocol/vouch/blob/main/schemas/vouch-policy-1.json">
                            schemas/vouch-policy-1.json
                        </a>
                        ). Point <code>$schema</code> at it and an editor checks the file as you type.
                    </p>
                </section>
            )}
        </RefShell>
    );
}
