import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import TryIt from '../TryIt';
import NamedKeysDemo from './NamedKeysDemo';

export const metadata: Metadata = {
  title: 'Trust one company, and check every helper its agents make',
  description:
    'An agent gives its helper a grant that names the helper’s keys. Watch the Vouch Protocol guard in your browser take the helper’s call with both signatures and refuse a forged one.',
};

export default function NamedKeysPage() {
  return (
    <DemoPage
      current="/demos/named-keys/"
      eyebrow="Keys in grants"
      title="Your server knows Acme. It has never heard of the helper."
      intro="Acme’s agent makes a helper and gives it a grant that names the helper’s keys. You will watch the server take the helper’s call, and refuse one from somebody who only pretends to be the helper."
      note="This page plays everybody: Acme, its agent, the helper, the forger and your server."
      proved="The server was told Acme’s two keys and nothing else. Each grant is signed with both keys of the one who gives it, and names the keys of the one who gets it. So the server can follow the signatures from Acme to the helper, and a call signed with any other key does not fit."
    >
      <NamedKeysDemo />
      <TryIt slug="named-keys" />
    </DemoPage>
  );
}
