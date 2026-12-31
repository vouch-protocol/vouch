import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import SpendingDemo from './SpendingDemo';

export const metadata: Metadata = {
  title: 'Spending limits: pay 40, pay 50, then a refusal',
  description:
    'Give an agent a signed budget of 100 dollars a day, let it pay twice, and watch the third payment get refused. The Vouch Protocol core running in your browser signs the budget and counts every payment.',
};

export default function SpendingPage() {
  return (
    <DemoPage
      current="/demos/spending-limits/"
      eyebrow="Spending limits"
      title="Give an agent a budget it can't talk its way past."
      intro="You will give an agent a signed budget of 100 dollars a day, pay 40, pay 50, and then watch the next 40 get refused."
      note="This page plays the payment server, and keeps the running total."
      proved="The limit travels in a credential that the owner signed. The server counts each payment it allows, refuses the one that would cross the line, and refuses a budget that was edited after signing."
    >
      <SpendingDemo />
    </DemoPage>
  );
}
