import type { Metadata } from 'next';
import { DATED_HEADER, DATED_REPORT_URL, ReportPage } from '../../report';

export const metadata: Metadata = {
    title: 'Vouch Protocol Specification, 4 December 2026',
    description: 'The 4 December 2026 version of the Vouch Protocol Community Group report.',
};

export default function Page() {
    return (
        <ReportPage
            eyebrow="Specification, 4 December 2026"
            intro="This is the 4 December 2026 version of the Vouch Protocol specification, kept at a fixed address so it can be cited. The link below opens the text as it was published that day."
            readUrl={DATED_REPORT_URL}
            header={DATED_HEADER}
        />
    );
}
