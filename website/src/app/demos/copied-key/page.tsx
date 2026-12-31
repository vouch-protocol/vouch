import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import CopiedKeyDemo from './CopiedKeyDemo';

export const metadata: Metadata = {
  title: 'A copied key gives itself away',
  description:
    'An agent’s key is copied and a second copy starts running. Its two check-ins contradict each other, and anyone can prove it with the Vouch Protocol core running in your browser.',
};

export default function CopiedKeyPage() {
  return (
    <DemoPage
      current="/demos/copied-key/"
      eyebrow="Session chains"
      title="When a key is copied, the copy gives itself away."
      intro="You will copy an agent's key, let both copies check in, and watch the two signed check-ins add up to proof that two of them are running."
      note="This page plays the agent, the thief and the service that receives the check-ins."
      proved="Each run of an agent names the run before it. Two runs that both claim to follow the same one can't both be honest, and the two signed messages prove it to anyone who has the agent's public key."
    >
      <CopiedKeyDemo />
    </DemoPage>
  );
}
