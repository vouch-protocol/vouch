import type { Metadata } from 'next';
import { notFound } from 'next/navigation';
import { ReportPage, loadDatedVersions } from '../../report';

// One page for each entry of ../../dated-versions.json.
export const dynamicParams = false;

export function generateStaticParams() {
    return loadDatedVersions().map(({ date }) => ({ date }));
}

export function generateMetadata({ params }: { params: { date: string } }): Metadata {
    const version = loadDatedVersions().find((v) => v.date === params.date);
    if (!version) return {};
    return {
        title: `Vouch Protocol Specification, ${version.label}`,
        description: `The ${version.label} version of the Vouch Protocol Community Group report.`,
    };
}

export default function DatedReportPage({ params }: { params: { date: string } }) {
    const version = loadDatedVersions().find((v) => v.date === params.date);
    if (!version) notFound();
    const opens = version.fixed ? 'the text as it was published that day' : 'the report';
    return (
        <ReportPage
            eyebrow={`Specification, ${version.label}`}
            intro={`This is the ${version.label} version of the Vouch Protocol specification, kept at a fixed address so it can be cited. The link below opens ${opens}.`}
            readUrl={version.readUrl}
            header={version.header}
        />
    );
}
