import type { Metadata } from 'next';
import data from '../_data/refusals.json';
import type { RefusalData } from '../_components/types';
import { NewNote, RefHero } from '../_components/RefParts';
import RefusalsClient from './RefusalsClient';
import { REFUSAL_CODES } from './codes';

const refusals = data as unknown as RefusalData;

export const metadata: Metadata = {
    title: 'Refusal reasons reference',
    description:
        'Every message a guard, the policy rules or the verifier gives when it says no: what it means and how to fix it. Also the one-word codes a program can check for.',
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
                        When a guard, the policy rules or the verifier says no, it gives a short reason. The words are the
                        same in Python, TypeScript and Go. Here are all {total}. Each says what it means, how to fix it,
                        and the &quot;What to do&quot; line the refused caller sees. A refusal about a chain of grants, or
                        about a credential used twice, also carries a one-word code that a program can check for. Those
                        codes come first.
                        <NewNote
                            released={refusals.released}
                            marked={refusals.groups.some((g) => g.reasons.some((r) => r.newIn)) || REFUSAL_CODES.some((c) => c.newIn)}
                        />{' '}
                        Paste the reason or the code you got into the search box.
                    </>
                }
            />
            <RefusalsClient data={refusals} />
        </>
    );
}
