'use client';

import Link from 'next/link';
import { usePathname } from 'next/navigation';
import { useState } from 'react';
import ThemeToggle from './ThemeToggle';
import OSSwitcher from './OSSwitcher';
import { useVisitorPath } from '@/lib/visitor-path';

// The four top-level destinations. Everything else is reached through the Docs
// hub, the Start paths and the footer.
const LINKS = [
    { href: '/start/', label: 'Start' },
    { href: '/demos/', label: 'Demos' },
    { href: '/docs/', label: 'Docs' },
    { href: '/blog/', label: 'Blog' },
];

const navLinkClass = (active: boolean) =>
    `font-mono uppercase text-[0.7rem] leading-none tracking-[0.14em] no-underline border-b pb-0.5 transition-colors ${
        active ? 'text-burgundy border-burgundy' : 'border-transparent text-ink-soft hover:text-burgundy hover:border-burgundy'
    }`;

function isActive(pathname: string | null, href: string) {
    return pathname === href || (href !== '/' && (pathname?.startsWith(href) ?? false));
}

export default function Nav() {
    const pathname = usePathname();
    const [open, setOpen] = useState(false);
    // A visitor who picked a path sees Start marked, so the way back is obvious.
    const [chosenPath] = useVisitorPath();
    const linkActive = (href: string) => isActive(pathname, href) || (href === '/start/' && chosenPath !== null);
    // The OS switcher only drives OSCodeBlock, which appears only on the FAQ and
    // Help pages. Hide it elsewhere so it does not show where it has nothing to toggle.
    const showOSSwitcher = ['/faq', '/help'].some(
        (r) => pathname === r || (pathname?.startsWith(r + '/') ?? false),
    );

    return (
        <nav className="sticky top-0 z-40 bg-parchment/95 backdrop-blur supports-[backdrop-filter]:bg-parchment/80 border-b border-rule">
            <div className="container-wide flex items-center justify-between py-5">
                <Link href="/" className="flex items-baseline gap-3 no-underline text-ink">
                    <span className="font-serif font-bold text-[1.35rem] tracking-tight">Vouch Protocol</span>
                    <span className="small-caps text-burgundy hidden sm:inline">An Open Standard</span>
                </Link>

                <div className="hidden md:flex items-center gap-7">
                    {LINKS.map((link) => (
                        <Link
                            key={link.href}
                            href={link.href}
                            aria-current={isActive(pathname, link.href) ? 'page' : undefined}
                            className={navLinkClass(linkActive(link.href))}
                        >
                            {link.label}
                        </Link>
                    ))}
                    {showOSSwitcher && <OSSwitcher />}
                    <ThemeToggle />
                    <a
                        href="https://github.com/vouch-protocol/vouch"
                        target="_blank"
                        rel="noopener noreferrer"
                        className="font-mono uppercase text-[0.7rem] tracking-[0.14em] no-underline border border-ink px-3.5 py-1.5 transition-colors hover:bg-ink hover:text-parchment"
                    >
                        GitHub
                    </a>
                </div>

                <button
                    onClick={() => setOpen(!open)}
                    className="md:hidden p-2 text-ink"
                    aria-label="Toggle menu"
                >
                    <svg className="w-5 h-5" fill="none" viewBox="0 0 24 24" stroke="currentColor" strokeWidth={1.5}>
                        {open ? (
                            <path strokeLinecap="round" strokeLinejoin="round" d="M6 18L18 6M6 6l12 12" />
                        ) : (
                            <path strokeLinecap="round" strokeLinejoin="round" d="M4 6h16M4 12h16M4 18h16" />
                        )}
                    </svg>
                </button>
            </div>

            {open && (
                <div className="md:hidden border-t border-rule bg-parchment">
                    <div className="container-wide py-4 flex flex-col gap-3">
                        {LINKS.map((link) => (
                            <Link
                                key={link.href}
                                href={link.href}
                                onClick={() => setOpen(false)}
                                aria-current={isActive(pathname, link.href) ? 'page' : undefined}
                                className={`font-mono uppercase text-[0.7rem] tracking-[0.14em] no-underline py-1 ${
                                    linkActive(link.href) ? 'text-burgundy' : 'text-ink-soft hover:text-burgundy'
                                }`}
                            >
                                {link.label}
                            </Link>
                        ))}
                        <a
                            href="https://github.com/vouch-protocol/vouch"
                            target="_blank"
                            rel="noopener noreferrer"
                            className="font-mono uppercase text-[0.7rem] tracking-[0.14em] text-ink-soft hover:text-burgundy no-underline py-1"
                        >
                            GitHub
                        </a>
                        {showOSSwitcher && (
                            <div className="pt-3 flex flex-col gap-2">
                                <span className="font-mono uppercase text-[0.6rem] tracking-[0.14em] text-ink-faint">Commands for</span>
                                <OSSwitcher />
                            </div>
                        )}
                        <div className="pt-2"><ThemeToggle /></div>
                    </div>
                </div>
            )}
        </nav>
    );
}
