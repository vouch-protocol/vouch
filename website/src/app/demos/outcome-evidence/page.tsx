import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import OutcomeDemo from './OutcomeDemo';

export const metadata: Metadata = {
  title: 'Outcome evidence: say it first, prove it later',
  description:
    'An agent seals a forecast before the result is known, and a neutral party settles it later. Changing the forecast or backdating the result gets refused by the Vouch Protocol core running in your browser.',
};

export default function OutcomePage() {
  return (
    <DemoPage
      current="/demos/outcome-evidence/"
      eyebrow="Outcome evidence"
      title="A track record nobody can pick and choose."
      intro="You will watch an agent seal a forecast before the result is known, have someone else settle it, and see a changed forecast and a backdated result get refused."
      note="This page plays the agent and the weather station that settles the forecast."
      proved="The agent signed a sealed form of its forecast first. The settlement had to open that exact seal, and it had to come after it, so the record can't be rewritten once the answer is known."
    >
      <OutcomeDemo />
    </DemoPage>
  );
}
