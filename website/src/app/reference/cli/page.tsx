import type { Metadata } from 'next';
import data from '../_data/cli.json';
import type { CliData } from '../_components/types';
import { RefHero } from '../_components/RefParts';
import CliClient from './CliClient';

const cli = data as unknown as CliData;

export const metadata: Metadata = {
    title: 'Command-line reference',
    description:
        'Every vouch command and flag: usage, defaults, allowed values and worked examples, generated from the command line itself.',
};

export default function CliReferencePage() {
    const commands = cli.commands.filter((c) => !c.group);
    const flags = commands.reduce((n, c) => n + c.options.length, 0);
    return (
        <>
            <RefHero
                eyebrow="Reference · Command line"
                title="Every vouch command and flag."
                current="/reference/cli/"
                lede={
                    <>
                        {commands.length} commands and {flags} flags and arguments, read from the command line itself, with
                        the defaults it uses and examples you can paste. Install it with{' '}
                        <code>pip install vouch-protocol</code>, then run <code>vouch &lt;command&gt; --help</code> for the
                        same text in your terminal.
                    </>
                }
            />
            <CliClient data={cli} />
        </>
    );
}
