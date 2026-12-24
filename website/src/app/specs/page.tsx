import Link from 'next/link';
import type { Metadata } from 'next';
import { ExternalLink, DATED_REPORT_URL, LATEST_REPORT_URL, SUMMARY_URL, loadReportHeader } from './report';

export const metadata: Metadata = {
    title: 'Specifications',
    description: 'The Vouch Protocol specification: the Community Group report, its executive summary and the conformance levels.',
};

export default function SpecsPage() {
    const header = loadReportHeader();
    const entries: Array<{ name: string; text: string; href: string; internal: boolean }> = [
        {
            name: 'Latest report',
            text: `${header.title}. ${header.status}.`,
            href: '/specs/CG-REPORT/',
            internal: true,
        },
        {
            name: `Report, ${header.status.replace('Community Group Report, ', '')}`,
            text: 'The dated version of the report, kept at a stable address so it can be cited.',
            href: '/specs/CG-REPORT/2026-12-04/',
            internal: true,
        },
        {
            name: 'Executive summary',
            text: 'A short plain-English tour of the report.',
            href: '/specs/cg-report-executive-summary/',
            internal: true,
        },
        {
            name: 'Conformance levels',
            text: 'What a deployment has to do at each of the three levels.',
            href: '/conformance/',
            internal: true,
        },
    ];
    return (
        <>
            <section className="border-b border-rule">
                <div className="container-wide py-16 md:py-20">
                    <div className="eyebrow mb-5">Specifications</div>
                    <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
                        The Vouch Protocol specification
                    </h1>
                    <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
                        This is where the Vouch Protocol specification lives. The full text is a Community Group
                        report. Start here to find the latest version, a dated copy you can cite, and a short
                        summary.
                    </p>
                </div>
            </section>
            <section>
                <div className="container-wide py-12 md:py-16">
                    <ul className="list-none">
                        {entries.map((entry) => (
                            <li key={entry.href} className="py-4 border-b border-rule-light">
                                <p className="font-serif text-[1.08rem] leading-snug">
                                    <Link
                                        href={entry.href}
                                        className="text-ink no-underline border-b border-rule hover:text-burgundy hover:border-burgundy transition-colors"
                                    >
                                        {entry.name}
                                    </Link>
                                </p>
                                <p className="text-[0.9rem] leading-snug text-ink-faint mt-1">{entry.text}</p>
                            </li>
                        ))}
                    </ul>
                    <p className="font-serif text-[1.05rem] leading-relaxed text-ink-soft max-w-prose mt-10">
                        The source files are on GitHub: the{' '}
                        <ExternalLink href={LATEST_REPORT_URL}>report</ExternalLink>, the{' '}
                        <ExternalLink href={DATED_REPORT_URL}>report as first published</ExternalLink> and the{' '}
                        <ExternalLink href={SUMMARY_URL}>executive summary</ExternalLink>.
                    </p>
                </div>
            </section>
        </>
    );
}
