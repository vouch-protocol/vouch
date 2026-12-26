import type { Metadata } from 'next';
import data from '../_data/policy.json';
import type { PolicyData } from '../_components/types';
import { NewNote, RefHero } from '../_components/RefParts';
import PolicyClient from './PolicyClient';

const policy = data as unknown as PolicyData;

export const metadata: Metadata = {
    title: 'Policy file reference',
    description:
        'Every setting in vouch-policy.json: what it does, its default, the values it takes, an example, and the message you get when a value is wrong.',
};

export default function PolicyReferencePage() {
    return (
        <>
            <RefHero
                eyebrow="Reference · Policy file"
                title="Every setting in vouch-policy.json."
                current="/reference/policy/"
                lede={
                    <>
                        One file says who may call a service, what a credential must look like, and what each caller
                        may do. Python, TypeScript and Go read it the same way. Here are all {policy.keys.length}{' '}
                        settings. Each shows its default, the values it takes, and the message you get when a value is
                        wrong. There is a whole file to copy, too.
                        <NewNote released={policy.released} marked={policy.keys.some((k) => k.newIn)} /> To check your
                        own file, run <code>vouch policy check</code>.
                    </>
                }
            />
            <PolicyClient data={policy} />
        </>
    );
}
