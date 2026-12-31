import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import PositionDemo from './PositionDemo';

export const metadata: Metadata = {
  title: 'Position check: do the neighbours agree where the robot is?',
  description:
    'A robot says where it is. Three others have each signed how far away they measured it. A false claim is refused by the Vouch Protocol core in your browser.',
};

export default function PositionPage() {
  return (
    <DemoPage
      current="/demos/position-check/"
      eyebrow="Robots · position"
      title="A robot says where it is. Its neighbours check."
      intro="You will let a robot claim a position, compare it with signed distance measurements from three others, and watch a false claim get refused."
      note="This page plays the robot and the three that measure it. The distances are worked out from where the robot really stands, in place of a real range sensor."
      proved="A position is believed only when enough different observers signed measurements that fit it. A claim from somewhere else, or an edited measurement, does not get enough support."
    >
      <PositionDemo />
    </DemoPage>
  );
}
