import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import HistoryDemo from './HistoryDemo';

export const metadata: Metadata = {
  title: 'did:webvh: an identity with a history nobody can quietly edit',
  description:
    'Create a did:webvh identity, check its signed history, then swap in another key or another domain and watch it get refused. The Vouch Protocol core runs it in your browser.',
};

export default function HistoryPage() {
  return (
    <DemoPage
      current="/demos/identity-history/"
      eyebrow="did:webvh"
      title="A web identity that carries its own history."
      intro="You will create a web identity with a signed history file, check it, then try to slip another key into it and watch it get refused."
      note="This page holds the history file that a real site would publish. The domain acme.example is made up, and nothing is fetched."
      proved="A did:webvh name contains a fingerprint of the first entry of its history. Whoever hosts the file can't swap in another key or move the name elsewhere without the check failing."
    >
      <HistoryDemo />
    </DemoPage>
  );
}
