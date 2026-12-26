import type { Metadata } from 'next';
import data from '../_data/refusals.json';
import type { RefusalData } from '../_components/types';
import { RefHero } from '../_components/RefParts';
import RefusalsClient from './RefusalsClient';

const refusals = data as unknown as RefusalData;

export const metadata: Metadata = {
    title: 'Refusal reasons reference',
    description:
        'Every fixed reason a guard, the policy rules or the verifier gives when it refuses: what it means and how to fix it. Also the fixed codes a program can match on.',
};

export default function RefusalsReferencePage() {
    const total = refusals.groups.reduce((n, g) => n + g.reasons.length, 0);
    return (
        <>
            <RefHero
                eyebrow="Reference · Refusal reasons"
                title="Why was it refused, and how do I fix it?"
                current="/reference/refusals/"
                lede={
                    <>
                        When a guard, the policy rules or the verifier says no, it says why in a fixed phrase, the same in
                        Python, TypeScript and Go. Here are all {total} of them, each with what it means, how to fix it, and the short "What to do" line a refused caller sees in the help field.
                        The fixed codes for a chain of grants, and for a credential used twice, come first. Paste the reason or the code you got into the search box.
                    </>
                }
            />
            <RefusalsClient data={refusals} />
        </>
    );
}
