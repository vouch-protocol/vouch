import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import ExceptDemo from './ExceptDemo';

export const metadata: Metadata = {
  title: 'Keep part of a folder closed, and cap how long a grant lasts',
  description:
    'An agent may read your reports, except the salary file, under a grant of no more than 8 hours. Watch the Vouch Protocol guard in your browser allow and refuse each call.',
};

export default function ExceptPage() {
  return (
    <DemoPage
      current="/demos/except-rules/"
      eyebrow="Policy rules"
      title="Yes to the folder, no to one file in it."
      intro="You will let an agent read a reports folder but not the salaries file, and watch the guard refuse that file and any grant that lasts too long."
      note="This page plays your server: it runs the guard with the rules shown below."
      proved="The server's rules are the outer wall. An except closes a file even when the agent's grant covers the whole folder, and maxGrantLifetime turns away a grant that was made to last longer than you accept."
    >
      <ExceptDemo />
    </DemoPage>
  );
}
