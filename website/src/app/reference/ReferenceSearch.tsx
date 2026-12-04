'use client';

import React, { useMemo, useState } from 'react';
import { matches } from './_components/RefShell';

export interface IndexEntry {
    kind: string;
    title: string;
    text: string;
    href: string;
}

/** One search box over every policy key, command, flag, route and reason. */
export default function ReferenceSearch({ entries }: { entries: IndexEntry[] }) {
    const [query, setQuery] = useState('');
    const found = useMemo(
        () => (query.trim().length < 2 ? [] : entries.filter((e) => matches(query, e.title, e.text)).slice(0, 40)),
        [entries, query],
    );
    return (
        <div className="max-w-prose-wide">
            <label className="block">
                <span className="eyebrow mb-3 block">Search the reference</span>
                <input
                    type="search"
                    value={query}
                    onChange={(e) => setQuery(e.target.value)}
                    placeholder="maxLifetime, --valid-for, /sign, credential already used"
                    className="w-full bg-parchment-warm border border-rule px-4 py-3 text-[1rem] text-ink placeholder:text-ink-faint focus:outline-none focus:border-burgundy font-serif"
                />
            </label>
            {query.trim().length >= 2 && (
                <ul className="list-none mt-5 space-y-3">
                    {found.length === 0 && <li className="font-serif italic text-ink-faint">Nothing matches.</li>}
                    {found.map((e) => (
                        <li key={`${e.kind}-${e.title}`}>
                            <a href={e.href} className="no-underline group block">
                                <span className="font-mono uppercase text-[0.62rem] tracking-[0.14em] text-ink-faint mr-3">{e.kind}</span>
                                <span className="font-mono text-[0.9rem] text-ink group-hover:text-burgundy break-words">{e.title}</span>
                                <span className="block text-ink-soft text-[0.9rem] mt-0.5">{e.text}</span>
                            </a>
                        </li>
                    ))}
                </ul>
            )}
        </div>
    );
}
