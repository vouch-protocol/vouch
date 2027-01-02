import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import TrifectaDemo from './TrifectaDemo';

export const metadata: Metadata = {
  title: 'The dangerous mix: check an agent’s tools before you give them out',
  description:
    'Pick the tools an agent gets and watch the check warn when one agent can read private data, read text from strangers and send data out. The same check as vouch trifecta, running in your browser.',
};

export default function TrifectaPage() {
  return (
    <DemoPage
      current="/demos/trifecta/"
      keys={false}
      eyebrow="Tool check"
      title="Three abilities that should not sit in one agent."
      intro="You will pick an agent's tools and watch the set get refused once it can read private data, read text from strangers and send data out. Then you label a grant for vouch run and see which step the kernel refuses."
      note="The first step is the check that the vouch trifecta command runs. It reads tool names, so it is a first look. The second step compiles your labeled grant with the Vouch Protocol core, which gives the same rule set vouch run hands to the kernel, and counts each step the way the kernel does."
      proved="Private data, text from strangers and a way to send things out are each fine alone. Together they let one bad web page talk an agent into leaking your data, and the check says so before the agent runs."
    >
      <TrifectaDemo />
    </DemoPage>
  );
}
