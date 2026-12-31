import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import RobotIdentityDemo from './RobotIdentityDemo';

export const metadata: Metadata = {
  title: 'Robot hardware identity: tied to one chip',
  description:
    'A robot’s identity is tied to a key in its hardware. Copying it to another body or changing the serial number is refused by the Vouch Protocol core in your browser.',
};

export default function RobotIdentityPage() {
  return (
    <DemoPage
      current="/demos/robot-identity/"
      eyebrow="Robots · hardware identity"
      title="An identity that stays with its body."
      intro="You will give a robot an identity tied to its chip, then try to move it to another chip or change its serial number, and watch both get refused."
      note="A throwaway key stands in for the robot's chip on this page. On a real robot that key lives in a TPM or secure element."
      proved="The robot's identity says which hardware key it belongs to, and that key signed for this robot. A verifier that knows the chip refuses the identity anywhere else."
    >
      <RobotIdentityDemo />
    </DemoPage>
  );
}
