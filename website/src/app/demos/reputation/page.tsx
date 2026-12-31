import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import ReputationDemo from './ReputationDemo';

export const metadata: Metadata = {
  title: 'Reputation from signed receipts',
  description:
    'Customers sign receipts for what an agent did. The score is worked out from those receipts in your browser by the Vouch Protocol core, so a forged or repeated receipt does not count.',
};

export default function ReputationPage() {
  return (
    <DemoPage
      current="/demos/reputation/"
      eyebrow="Reputation"
      title="A score you can work out yourself."
      intro="You will have a shop sign receipts for an agent's work, watch the score move, and see a forged receipt and a repeated one get left out."
      note="This page plays the shop that signs receipts and the server that reads them."
      proved="The score comes from receipts that other people signed, by a rule anyone can run. Nobody has to trust a number a server made up, and a receipt that was edited or counted before adds nothing."
    >
      <ReputationDemo />
    </DemoPage>
  );
}
