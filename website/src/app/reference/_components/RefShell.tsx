'use client';

import React from 'react';

export interface NavGroup {
    id: string;
    title: string;
    items: { id: string; title: string }[];
}

/**
 * The two-column layout every reference page uses: the marginalia (section
 * links and a search box) on the left, the entries on the right. The page
 * filters its own entries by `query`.
 */
export default function RefShell({
    label,
    nav,
    query,
    onQuery,
    shown,
    total,
    children,
}: {
    label: string;
    nav: NavGroup[];
    query: string;
    onQuery: (q: string) => void;
    shown: number;
    total: number;
    children: React.ReactNode;
}) {
    return (
        <section>
            <div className="container-wide py-12 md:py-16">
                <div className="grid lg:grid-cols-[240px_1fr] gap-12 lg:gap-16">
                    <aside className="lg:sticky lg:top-24 lg:self-start lg:max-h-[calc(100vh-7rem)] lg:overflow-y-auto">
                        <label className="block mb-6">
                            <span className="eyebrow-faint mb-2 block">Search {label}</span>
                            <input
                                type="search"
                                value={query}
                                onChange={(e) => onQuery(e.target.value)}
                                placeholder="name, text or value"
                                className="w-full bg-parchment-warm border border-rule px-3 py-2 text-sm text-ink placeholder:text-ink-faint focus:outline-none focus:border-burgundy font-serif"
                            />
                            {query && (
                                <span className="font-mono text-[0.7rem] text-ink-faint mt-2 block">
                                    {shown} of {total}
                                </span>
                            )}
                        </label>
                        <div className="eyebrow mb-3 border-b border-rule pb-2">{label}</div>
                        <nav>
                            {nav.map((group) => (
                                <div key={group.id} className="mb-4">
                                    <a href={`#${group.id}`} className="marginalia-link !text-burgundy">
                                        {group.title}
                                    </a>
                                    {group.items.length > 0 && (
                                        <div className="ml-3 mt-1 space-y-1">
                                            {group.items.map((item) => (
                                                <a
                                                    key={item.id}
                                                    href={`#${item.id}`}
                                                    className="block font-mono text-[0.74rem] text-ink-soft hover:text-burgundy no-underline break-all"
                                                >
                                                    {item.title}
                                                </a>
                                            ))}
                                        </div>
                                    )}
                                </div>
                            ))}
                        </nav>
                    </aside>
                    <div className="min-w-0">
                        {shown === 0 ? (
                            <div className="py-16">
                                <p className="font-serif italic text-ink-faint mb-3">Nothing matches your search.</p>
                                <button
                                    onClick={() => onQuery('')}
                                    className="font-mono uppercase text-[0.7rem] tracking-wider text-burgundy hover:text-burgundy-dark"
                                >
                                    Clear search
                                </button>
                            </div>
                        ) : (
                            children
                        )}
                    </div>
                </div>
            </div>
        </section>
    );
}

/** True when every word of the query appears somewhere in the texts. */
export function matches(query: string, ...texts: unknown[]): boolean {
    const q = query.trim().toLowerCase();
    if (!q) return true;
    const hay = texts
        .map((t) => (typeof t === 'string' ? t : JSON.stringify(t ?? '')))
        .join(' ')
        .toLowerCase();
    return q.split(/\s+/).every((word) => hay.includes(word));
}

/** Read the query from ?q= once, so a search can be shared as a link. */
export function useInitialQuery(): [string, (q: string) => void] {
    const [query, setQuery] = React.useState('');
    React.useEffect(() => {
        try {
            const q = new URLSearchParams(window.location.search).get('q');
            if (q) setQuery(q);
        } catch {
            /* no URL to read */
        }
    }, []);
    return [query, setQuery];
}
