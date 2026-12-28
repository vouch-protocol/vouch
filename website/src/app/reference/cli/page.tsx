import type { Metadata } from 'next';
import data from '../_data/cli.json';
import type { CliData } from '../_components/types';
import { NewNote, RefHero } from '../_components/RefParts';
import CliClient from './CliClient';

const cli = data as unknown as CliData;

export const metadata: Metadata = {
    title: 'Command-line reference',
    description:
        'Every vouch command, with its options, defaults and an example to copy, read from the command line itself.',
};

export default function CliReferencePage() {
    const commands = cli.commands.filter((c) => !c.group);
    const flags = commands.reduce((n, c) => n + c.options.length, 0);
    const marked = commands.some((c) => c.newIn || c.options.some((o) => o.newIn));
    return (
        <>
            <RefHero
                eyebrow="Reference · Command line"
                title="Every vouch command and option."
                current="/reference/cli/"
                lede={
                    <>
                        All {commands.length} vouch commands, each with its options, defaults and an example to copy.
                        That is {flags} options and arguments in all, read from the command line itself.
                        <NewNote released={cli.released} marked={marked} not={`${cli.released?.version} yet`} /> Install it with{' '}
                        <code>pip install vouch-protocol</code>. Then <code>vouch &lt;command&gt; --help</code> shows the
                        same text in your terminal.
                    </>
                }
            />
            <CliClient data={cli} />
        </>
    );
}
