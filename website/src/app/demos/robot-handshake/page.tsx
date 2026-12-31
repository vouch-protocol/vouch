import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import HandshakeDemo from './HandshakeDemo';

export const metadata: Metadata = {
  title: 'Robot handshake: two strangers agree what they will do together',
  description:
    'Two robots from different companies prove who they are over three signed messages and agree only the tasks both offer. The Vouch Protocol core runs it in your browser.',
};

export default function HandshakePage() {
  return (
    <DemoPage
      current="/demos/robot-handshake/"
      eyebrow="Robots · handshake"
      title="Two robots meet, and agree what they may do together."
      intro="You will watch two robots exchange three signed messages, end up with only the tasks both offered, and refuse a message that slips in an extra task."
      note="This page plays both robots."
      proved="Each robot checked the other's signature, and the session holds only what one proposed and the other offered. Nobody can add a task along the way."
    >
      <HandshakeDemo />
    </DemoPage>
  );
}
