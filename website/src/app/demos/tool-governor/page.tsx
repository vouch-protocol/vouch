import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import GovernorDemo from './GovernorDemo';

export const metadata: Metadata = {
  title: 'Tool governor: a web page cannot redirect your email',
  description:
    'You ask your agent to send a note to one person. A web page it reads says to send it somewhere else. Watch the tool governor keep the address yours, with the Vouch Protocol core running in your browser.',
};

export default function GovernorPage() {
  return (
    <DemoPage
      current="/demos/tool-governor/"
      eyebrow="Tool governor"
      title="What a web page says can't become your instruction."
      intro="You will ask an agent to email one person, let a web page tell it to email someone else, and watch the second address get refused."
      note="This page plays the agent, the governor beside it and the mail tool."
      proved="Your words were signed, so they rank above text the agent merely read. The permission for this task could only take the address from your words, and the mail tool refused any other address."
    >
      <GovernorDemo />
    </DemoPage>
  );
}
