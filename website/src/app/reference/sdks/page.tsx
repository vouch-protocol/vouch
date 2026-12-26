import type { Metadata } from 'next';
import data from '../_data/sdks.json';
import type { SdkData } from '../_components/types';
import { NewNote, RefHero } from '../_components/RefParts';
import SdksClient from './SdksClient';

const sdks = data as unknown as SdkData;

export const metadata: Metadata = {
    title: '.NET, JVM and Swift reference',
    description:
        'The public classes and methods of the .NET, JVM and Swift packages of Vouch Protocol, each with its doc comment, read from the package source.',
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
                        All three packages call the same Rust core. So a credential signed in one checks out in the
                        others. Here are their public types and {members} methods and properties, each with its doc
                        comment, read from the package source.
                        <NewNote
                            released={sdks.released}
                            marked={sdks.languages.some((l) => l.types.some((t) => t.newIn || t.members.some((m) => m.newIn)))}
                            not="the released packages yet"
                        />{' '}
                        Go and Rust have their own reference sites, linked below.
                    </>
                }
            />
            <SdksClient data={sdks} />
        </>
    );
}
