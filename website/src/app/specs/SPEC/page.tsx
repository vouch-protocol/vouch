import type { Metadata } from 'next';
import { LATEST_REPORT_URL, ReportPage } from '../report';

export const metadata: Metadata = {
    title: 'Vouch Protocol Specification',
    description: 'The latest Vouch Protocol specification: the Community Group report.',
};

export default function Page() {
    return <ReportPage eyebrow="Specification" intro="This is the Vouch Protocol specification, written as a W3C Community Group report. It says how agents and robots prove who they are, who allowed them to act, and what they did." readUrl={LATEST_REPORT_URL} />;
}
