import fs from 'node:fs';
import path from 'node:path';
import Link from 'next/link';
import datedVersions from './dated-versions.json';

// The report header is read from the report itself at build time, so the
// title, date, revision and editor here never go stale.
const REPORT_FILE = path.join(process.cwd(), '..', 'docs', 'specs', 'w3c-cg-report.md');

const GITHUB = 'https://github.com/vouch-protocol/vouch/blob';
export const LATEST_REPORT_URL = `${GITHUB}/main/docs/specs/w3c-cg-report.md`;
export const SUMMARY_URL = `${GITHUB}/main/docs/specs/cg-report-executive-summary.md`;

export interface ReportHeader {
    title: string;
    status: string;
    revision: string;
    editor: string;
}

function labelled(head: string, name: string): string {
    const match = head.match(new RegExp(`\\*\\*${name}:\\*\\*[ \\t]*\\n?[ \\t]*(.+)`));
    if (!match) {
        throw new Error(`Report header has no "${name}" line in ${REPORT_FILE}`);
    }
    return match[1].trim();
}

export function loadReportHeader(): ReportHeader {
    const head = fs.readFileSync(REPORT_FILE, 'utf8').slice(0, 4000);
    const title = head.match(/^#\s+(.+)$/m);
    const status = head.match(/^\*\*(Community Group Report,[^*]+)\*\*$/m);
    if (!title || !status) {
        throw new Error(`Report header is missing its title or status line in ${REPORT_FILE}`);
    }
    return {
        title: title[1].trim(),
        status: status[1].trim(),
        revision: labelled(head, 'Specification revision'),
        editor: labelled(head, 'Editor'),
    };
}

export interface DatedVersion {
    /** The date in the address, such as 2026-12-04. */
    date: string;
    /** The same date in words, such as 4 December 2026. */
    label: string;
    /** Whether its text is tied to the commit that published it. */
    fixed: boolean;
    /** Where the text of this version is. */
    readUrl: string;
    header: ReportHeader;
}

// Every dated version, the newest first. dated-versions.json holds the SHA-256
// of the text of each one. A published version has its commit and its header
// there too, so its page always opens the same text. Until then the newest one
// is the report itself, and a test compares the report with its SHA-256.
export function loadDatedVersions(): DatedVersion[] {
    return datedVersions.map(({ date, commit, header: published }) => {
        const header = published ?? loadReportHeader();
        return {
            date,
            label: header.status.replace('Community Group Report, ', ''),
            fixed: commit !== undefined,
            readUrl: commit ? `${GITHUB}/${commit}/docs/specs/w3c-cg-report.md` : LATEST_REPORT_URL,
            header,
        };
    });
}

const LINK =
    'text-ink no-underline border-b border-rule hover:text-burgundy hover:border-burgundy transition-colors';

export function ExternalLink({ href, children }: { href: string; children: React.ReactNode }) {
    return (
        <a href={href} className={LINK}>
            {children}
        </a>
    );
}

export interface ReportPageProps {
    eyebrow: string;
    heading?: string;
    intro: string;
    readUrl: string;
    readLabel?: string;
    /** The header of the newest version when left out. */
    header?: ReportHeader;
}

export function ReportPage({ eyebrow, heading, intro, readUrl, readLabel = 'Read the full report', header = loadDatedVersions()[0].header }: ReportPageProps) {
    const facts: Array<[string, string]> = [
        [header.title, 'Report'],
        [header.status, 'Status'],
        [header.revision, 'Specification revision'],
        [header.editor, 'Editor'],
    ];
    return (
        <>
            <section className="border-b border-rule">
                <div className="container-wide py-16 md:py-20">
                    <div className="eyebrow mb-5">{eyebrow}</div>
                    <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
                        {heading ?? header.title}
                    </h1>
                    <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose mb-8">{intro}</p>
                    <a
                        href={readUrl}
                        className="inline-block font-mono uppercase text-[0.75rem] tracking-[0.16em] text-ink no-underline border-b-2 border-ink pb-1 hover:text-burgundy hover:border-burgundy transition-colors"
                    >
                        {readLabel}
                    </a>
                </div>
            </section>
            <section>
                <div className="container-wide py-12 md:py-16">
                    <dl className="grid gap-x-10 gap-y-6 sm:grid-cols-2 mb-12">
                        {facts.map(([value, label]) => (
                            <div key={label} className="border-t-2 border-ink pt-3 flex flex-col-reverse">
                                <dt className="font-mono uppercase text-[0.66rem] tracking-[0.16em] text-ink-faint mt-1">
                                    {label}
                                </dt>
                                <dd className="font-serif text-[1.1rem] leading-snug text-ink">{value}</dd>
                            </div>
                        ))}
                    </dl>
                    <p className="font-serif text-[1.05rem] leading-relaxed text-ink-soft max-w-prose">
                        {readUrl === SUMMARY_URL ? (
                            <>
                                The whole specification is in the{' '}
                                <ExternalLink href={loadDatedVersions()[0].readUrl}>full report</ExternalLink>.
                            </>
                        ) : (
                            <>
                                For a shorter read, see the{' '}
                                <ExternalLink href={SUMMARY_URL}>executive summary</ExternalLink>.
                            </>
                        )}{' '}
                        To see what a
                        deployment has to do at each level, see the{' '}
                        <Link href="/conformance/" className={LINK}>
                            conformance levels
                        </Link>
                        . All reports are listed on the{' '}
                        <Link href="/specs/" className={LINK}>
                            specifications page
                        </Link>
                        .
                    </p>
                </div>
            </section>
        </>
    );
}
