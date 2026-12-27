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
 * A small "new in the next release" mark for an entry the last release did not have.
 * Entries are marked by the generated data (scripts/reference/released.json).
 */
export function NewBadge({ version, className = 'ml-2' }: { version?: string; className?: string }) {
    if (!version) return null;
    return (
        <span className={`inline-block align-middle ${className} px-1.5 py-px border border-burgundy text-burgundy font-mono font-normal uppercase text-[0.62rem] tracking-[0.12em] leading-normal whitespace-nowrap`}>
            new in the next release
        </span>
    );
}

const PACKAGE_NAMES: [string, string][] = [
    ['python', 'Python'],
    ['typescript', 'the TypeScript SDK'],
    ['dotnet', '.NET'],
    ['swift', 'Swift'],
    ['jvm', 'the JVM package'],
];

/** "and" between the last two names of a list. */
function joined(names: string[]): string {
    return names.length < 2 ? names.join('') : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`;
}

/**
 * "the released packages yet (4.4.1 for Python, 5.4.1 for the TypeScript
 * SDK, 4.4.0 for .NET and Swift; the JVM package has no release yet)", from
 * the numbers in scripts/reference/released.json.
 */
export function releasedPackages(released?: Released): string {
    const packages = released?.packages ?? {};
    const byVersion = new Map<string, string[]>();
    const none: string[] = [];
    for (const [key, name] of PACKAGE_NAMES) {
        const version = packages[key];
        if (!version) none.push(name);
        else byVersion.set(version, [...(byVersion.get(version) ?? []), name]);
    }
    if (byVersion.size === 0) return `${released?.version ?? 'the last release'} yet`;
    const parts = [...byVersion].map(([version, names]) => `${version} for ${joined(names)}`);
    const last = none.length ? `; ${joined(none)} ${none.length > 1 ? 'have' : 'has'} no release yet` : '';
    return `the released packages yet (${parts.join(', ')}${last})`;
}

/**
 * One sentence for a page lede: what the "new in" mark means. Shown only
 * when the page has a marked entry.
 */
export function NewNote({ released, marked, not = releasedPackages(released) }: { released?: Released; marked: boolean; not?: string }) {
    if (!released || !marked) return null;
    return (
        <>
            {' '}
            Anything marked &quot;new in the next release&quot; is not in {not}.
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
