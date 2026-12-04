import type { Metadata } from 'next';
import data from '../_data/policy.json';
import type { PolicyData } from '../_components/types';
import { RefHero } from '../_components/RefParts';
import PolicyClient from './PolicyClient';

const policy = data as unknown as PolicyData;

export const metadata: Metadata = {
    title: 'Policy file reference',
    description:
        'Every key of vouch-policy.json: what it does, its type, default and allowed values, an example, and the exact refusal the loader gives when a value is wrong.',
};

export default function PolicyReferencePage() {
    return (
        <>
            <RefHero
                eyebrow="Reference · Policy file"
                title="Every key of vouch-policy.json."
                current="/reference/policy/"
                lede={
                    <>
                        One file says who may call a service, what a credential may look like and what each caller may
                        do. Python, TypeScript and Go read it the same way. Here are all {policy.keys.length} keys, with
                        the default each one takes, the values it allows, a whole file you can copy, and the refusal you
                        get when a value is wrong. Check your own file with <code>vouch policy check</code>.
                    </>
                }
            />
            <PolicyClient data={policy} />
        </>
    );
}
