import React from 'react';
import Link from 'next/link';
import type { Released } from './types';

/** The reference's own sections, in the order the tabs show them. */
export const REFERENCE_TABS: { href: string; label: string; external?: boolean }[] = [
    { href: '/reference/', label: 'Overview' },
    { href: '/reference/policy/', label: 'Policy file' },
    { href: '/reference/cli/', label: 'Command line' },
    { href: '/reference/sidecar/', label: 'Sidecar API' },
    { href: '/reference/refusals/', label: 'Refusals' },
    { href: '/reference/python/', label: 'Python', external: true },
    { href: '/reference/typescript/', label: 'TypeScript', external: true },
    { href: '/reference/sdks/', label: '.NET, JVM, Swift' },
];

/** The page heading every reference page shares, with the section tabs. */
export function RefHero({
    eyebrow,
    title,
    lede,
    current,
}: {
    eyebrow: string;
    title: string;
    lede: React.ReactNode;
    current: string;
}) {
    return (
        <section className="border-b border-rule">
            <div className="container-wide pt-16 md:pt-20 pb-8">
                <div className="eyebrow mb-5">{eyebrow}</div>
                <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
                    {title}
                </h1>
                <div className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose mb-8">{lede}</div>
                <nav aria-label="Reference sections" className="flex flex-wrap gap-x-5 gap-y-2">
                    {REFERENCE_TABS.map((tab) => {
                        const active = tab.href === current;
                        const cls = `font-mono uppercase text-[0.68rem] tracking-[0.14em] no-underline border-b pb-0.5 ${
                            active ? 'text-burgundy border-burgundy' : 'text-ink-soft border-transparent hover:text-burgundy'
                        }`;
                        return tab.external ? (
                            <a key={tab.href} href={tab.href} className={cls}>
                                {tab.label}
                            </a>
                        ) : (
                            <Link key={tab.href} href={tab.href} className={cls} aria-current={active ? 'page' : undefined}>
                                {tab.label}
                            </Link>
                        );
                    })}
                </nav>
            </div>
        </section>
    );
}

/**
 * A small "new in 4.5.0" mark for an entry the last release did not have.
 * The number comes from the generated data (scripts/reference/released.json).
 */
export function NewBadge({ version, className = 'ml-2' }: { version?: string; className?: string }) {
    if (!version) return null;
    return (
        <span className={`inline-block align-middle ${className} px-1.5 py-px border border-burgundy text-burgundy font-mono font-normal uppercase text-[0.62rem] tracking-[0.12em] leading-normal whitespace-nowrap`}>
            new in {version}
        </span>
    );
}

/**
 * One sentence for a page lede: what the "new in" mark means. Shown only
 * when the page has a marked entry.
 */
export function NewNote({ released, marked, not = `${released?.version ?? ''} yet` }: { released?: Released; marked: boolean; not?: string }) {
    if (!released || !marked) return null;
    return (
        <>
            {' '}
            Anything marked &quot;new in {released.next}&quot; is not in {not}.
        </>
    );
}

/** Inline text with `code` spans. */
export function Inline({ text }: { text: string }) {
    const parts = text.split(/(`[^`]+`)/g);
    return (
        <>
            {parts.map((part, i) =>
                part.startsWith('`') && part.endsWith('`') && part.length > 1 ? (
                    <code key={i}>{part.slice(1, -1)}</code>
                ) : (
                    <React.Fragment key={i}>{part}</React.Fragment>
                ),
            )}
        </>
    );
}

/** A URL fragment for a name: lower case, letters, digits and dashes. */
export function slug(text: string): string {
    return text
        .toLowerCase()
        .replace(/[^a-z0-9]+/g, '-')
        .replace(/^-+|-+$/g, '');
}

/** Label/value rows for one entry. */
export function Facts({ rows }: { rows: [string, React.ReactNode][] }) {
    const shown = rows.filter(([, v]) => v !== null && v !== undefined && v !== '');
    if (shown.length === 0) return null;
    return (
        <dl className="grid grid-cols-[minmax(6.5rem,max-content)_1fr] gap-x-5 gap-y-1.5 my-3 text-[0.92rem]">
            {shown.map(([label, value]) => (
                <React.Fragment key={label}>
                    <dt className="font-mono uppercase text-[0.66rem] tracking-[0.14em] text-ink-faint pt-[0.2rem]">{label}</dt>
                    <dd className="text-ink-soft min-w-0 break-words">{value}</dd>
                </React.Fragment>
            ))}
        </dl>
    );
}
