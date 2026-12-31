import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import StopOrderDemo from './StopOrderDemo';

export const metadata: Metadata = {
  title: 'Robot stop orders: only the right person can stop it',
  description:
    'A safety officer signs a stop order for a robot. An order from a stranger or an edited order is refused. The Vouch Protocol core signs and checks it in your browser.',
};

export default function StopOrderPage() {
  return (
    <DemoPage
      current="/demos/stop-order/"
      eyebrow="Robots · stop orders"
      title="A stop order the robot can check for itself."
      intro="You will send a robot stop orders from its safety officer and from a stranger, and watch it obey only the real one."
      note="This page plays the safety officer, the stranger and the robot."
      proved="The robot holds a list of who may stop it. An order counts only when one of them signed it, and changing a word of it breaks the signature. It needs no network to check."
    >
      <StopOrderDemo />
    </DemoPage>
  );
}
