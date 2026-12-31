import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import ReachDemo from './ReachDemo';

export const metadata: Metadata = {
  title: 'Reach an agent by its name: signed addresses and sealed envelopes',
  description:
    'An agent signs where it can be reached, and you send it a sealed envelope. Watch a fake address, an old address and a damaged envelope get refused by the Vouch Protocol core in your browser.',
};

export default function ReachPage() {
  return (
    <DemoPage
      current="/demos/reach-by-did/"
      eyebrow="Reach agents by identity"
      title="Find an agent by who it is, not where it sits."
      intro="You will watch an agent sign its current address, send it an envelope, and see a fake address, an old address and a damaged envelope get refused."
      note="This page plays both agents and the lookup service. Nothing is sent over the network. The envelope's seal shows damage on the way; it does not hide the contents, and who sent it is shown by the signature inside."
      proved="An address only counts when the agent itself signed it, and a newer one replaces an older one. An envelope that changed on the way no longer matches its seal."
    >
      <ReachDemo />
    </DemoPage>
  );
}
