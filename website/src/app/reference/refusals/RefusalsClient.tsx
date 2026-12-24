'use client';

import React, { useMemo } from 'react';
import RefShell, { matches, useInitialQuery } from '../_components/RefShell';
import { Inline, slug } from '../_components/RefParts';
import type { RefusalData } from '../_components/types';

export default function RefusalsClient({ data }: { data: RefusalData }) {
    const [query, setQuery] = useInitialQuery();
    const total = data.groups.reduce((n, g) => n + g.reasons.length, 0);
    const groups = useMemo(
        () =>
            data.groups
                .map((g) => ({ ...g, reasons: g.reasons.filter((r) => matches(query, r.reason, r.meaning, r.fix, r.help ?? '', g.title)) }))
                .filter((g) => g.reasons.length > 0),
        [data.groups, query],
    );
    const shown = groups.reduce((n, g) => n + g.reasons.length, 0);
    const nav = groups.map((g) => ({ id: `group-${g.id}`, title: g.title, items: [] }));
    return (
        <RefShell label="reasons" nav={nav} query={query} onQuery={setQuery} shown={shown} total={total}>
            {groups.map((g) => (
                <section key={g.id} id={`group-${g.id}`} className="mb-16 scroll-mt-24">
                    <h2 className="font-serif font-semibold text-[1.7rem] tracking-tight mb-2 pb-3 border-b-2 border-ink">{g.title}</h2>
                    <p className="text-ink-soft leading-relaxed mb-8 max-w-prose">{g.description}</p>
                    {g.reasons.map((r) => (
                        <article key={r.reason} id={`reason-${slug(r.reason)}`} className="mt-8 first:mt-0 scroll-mt-24">
                            <h3 className="font-mono text-[0.98rem] text-burgundy break-words">{r.reason}</h3>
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
                        </article>
                    ))}
                </section>
            ))}
        </RefShell>
    );
}
