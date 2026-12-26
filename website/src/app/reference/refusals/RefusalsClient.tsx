'use client';

import React, { useMemo } from 'react';
import RefShell, { matches, useInitialQuery } from '../_components/RefShell';
import { Inline, NewBadge, slug } from '../_components/RefParts';
import type { RefusalData } from '../_components/types';
import { REFUSAL_CODES } from './codes';

export default function RefusalsClient({ data }: { data: RefusalData }) {
    const [query, setQuery] = useInitialQuery();
    const total = data.groups.reduce((n, g) => n + g.reasons.length, 0) + REFUSAL_CODES.length;
    const groups = useMemo(
        () =>
            data.groups
                .map((g) => ({ ...g, reasons: g.reasons.filter((r) => matches(query, r.reason, r.meaning, r.fix, r.help ?? '', r.code ?? '', g.title)) }))
                .filter((g) => g.reasons.length > 0),
        [data.groups, query],
    );
    // The codes that match the search, and the codes of the reasons that do.
    const codes = useMemo(() => {
        const named = new Set(groups.flatMap((g) => g.reasons.map((r) => r.code)));
        return REFUSAL_CODES.filter((c) => named.has(c.code) || matches(query, c.code, c.meaning));
    }, [groups, query]);
    const shown = groups.reduce((n, g) => n + g.reasons.length, 0) + codes.length;
    const nav = [
        ...(codes.length > 0 ? [{ id: 'codes', title: 'Fixed codes', items: [] }] : []),
        ...groups.map((g) => ({ id: `group-${g.id}`, title: g.title, items: [] })),
    ];
    return (
        <RefShell label="reasons and codes" nav={nav} query={query} onQuery={setQuery} shown={shown} total={total}>
            {codes.length > 0 && (
                <section id="codes" className="mb-16 scroll-mt-24">
                    <h2 className="font-serif font-semibold text-[1.7rem] tracking-tight mb-2 pb-3 border-b-2 border-ink">Fixed codes</h2>
                    <p className="text-ink-soft leading-relaxed mb-6 max-w-prose">
                        When a chain of grants is the problem, or a credential was already used, the refusal also has a{' '}
                        <code>code</code>. It is one word, spelled the same in every language, so your program can match on it. When
                        there is no code, match on the reason. The{' '}
                        <a className="prose-link" href="/help/#refusal-codes">guide</a> shows an example and where to find the code.
                        {data.released && (
                            <>
                                {' '}
                                The <code>code</code> field, and the lookup that gives the code for a reason (<code>code_for</code> from{' '}
                                <code>vouch.refusals</code> in Python, <code>codeFor</code> in TypeScript and Java,{' '}
                                <code>CodeFor</code> in Go and .NET, <code>code(forReason:)</code> in Swift), are new in {data.released.next}. Most code words below
                                were already in refusal text before. The ones marked new were not.
                            </>
                        )}
                    </p>
                    <dl className="space-y-3">
                        {codes.map((c) => (
                            <div key={c.code} id={`code-${slug(c.code)}`} className="scroll-mt-24">
                                <dt className="font-mono text-[0.92rem] text-burgundy break-words">
                                    {c.code}
                                    <NewBadge version={c.newIn} />
                                </dt>
                                <dd className="text-ink-soft leading-relaxed">
                                    <Inline text={c.meaning} />
                                </dd>
                            </div>
                        ))}
                    </dl>
                </section>
            )}
            {groups.map((g) => (
                <section key={g.id} id={`group-${g.id}`} className="mb-16 scroll-mt-24">
                    <h2 className="font-serif font-semibold text-[1.7rem] tracking-tight mb-2 pb-3 border-b-2 border-ink">{g.title}</h2>
                    <p className="text-ink-soft leading-relaxed mb-8 max-w-prose">{g.description}</p>
                    {g.reasons.map((r) => (
                        <article key={r.reason} id={`reason-${slug(r.reason)}`} className="mt-8 first:mt-0 scroll-mt-24">
                            <h3 className="font-mono text-[0.98rem] text-burgundy break-words">
                                {r.reason}
                                <NewBadge version={r.newIn} />
                            </h3>
                            <p className="text-ink-soft leading-relaxed mt-2">
                                <Inline text={r.meaning} />
                            </p>
                            <p className="text-ink leading-relaxed mt-1">
                                <span className="font-mono uppercase text-[0.66rem] tracking-[0.14em] text-ink-faint mr-2">Fix</span>
                                <Inline text={r.fix} />
                            </p>
                            {r.help && (
                                <p className="text-ink leading-relaxed mt-1">
                                    <span className="font-mono uppercase text-[0.66rem] tracking-[0.14em] text-ink-faint mr-2">What to do</span>
                                    <Inline text={r.help} />
                                </p>
                            )}
                            {r.code && (
                                <p className="text-ink leading-relaxed mt-1">
                                    <span className="font-mono uppercase text-[0.66rem] tracking-[0.14em] text-ink-faint mr-2">Code</span>
                                    <a className="prose-link" href={`#code-${slug(r.code)}`}>
                                        <code>{r.code}</code>
                                    </a>
                                </p>
                            )}
                        </article>
                    ))}
                </section>
            ))}
        </RefShell>
    );
}
