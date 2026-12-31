import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import MediaDemo from './MediaDemo';

export const metadata: Metadata = {
  title: 'Signed media: change one dot and the signature fails',
  description:
    'Sign a small picture in your browser, check who signed it, then change one dot or the signer’s name and watch the check fail. The Vouch Protocol core signs and checks it on your device.',
};

export default function MediaPage() {
  return (
    <DemoPage
      current="/demos/signed-media/"
      eyebrow="Signed media"
      title="Sign a picture, then try to change it."
      intro="You will sign a small picture, see who signed it, and then watch the check fail as soon as you paint one dot on it."
      note="The picture stays on your device. The signature is a separate record that travels with the file."
      proved="The record names the signer and holds a fingerprint of the file. Change the file, or the name in the record, and the check says no."
    >
      <MediaDemo />
    </DemoPage>
  );
}
