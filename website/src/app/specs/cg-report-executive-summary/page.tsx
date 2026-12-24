import type { Metadata } from 'next';
import { ReportPage, SUMMARY_URL } from '../report';

export const metadata: Metadata = {
    title: 'Specification Executive Summary',
    description: 'A short, plain-English summary of the Vouch Protocol Community Group report.',
};

export default function Page() {
    return (
        <ReportPage
            eyebrow="Executive summary"
            heading="Executive summary of the specification"
            intro="This is a short summary of the Vouch Protocol specification. It is the quickest way to see what the report covers before you read the whole thing."
            readUrl={SUMMARY_URL}
            readLabel="Read the executive summary"
        />
    );
}
