import type { Metadata } from 'next';
import data from '../_data/sdks.json';
import type { SdkData } from '../_components/types';
import { RefHero } from '../_components/RefParts';
import SdksClient from './SdksClient';

const sdks = data as unknown as SdkData;

export const metadata: Metadata = {
    title: '.NET, JVM and Swift reference',
    description:
        'The public classes and methods of the .NET, JVM and Swift packages of Vouch Protocol, with their doc comments, read from the wrapper source.',
};

export default function SdksReferencePage() {
    const members = sdks.languages.reduce((n, l) => n + l.memberCount, 0);
    return (
        <>
            <RefHero
                eyebrow="Reference · .NET, JVM, Swift"
                title="The .NET, JVM and Swift packages."
                current="/reference/sdks/"
                lede={
                    <>
                        All three call the same Rust core, so a credential signed in one verifies in every other. Here are
                        their public types and {members} members, with the doc comment of each, read from the wrapper
                        source. Go and Rust have their own reference sites, linked below.
                    </>
                }
            />
            <SdksClient data={sdks} />
        </>
    );
}
