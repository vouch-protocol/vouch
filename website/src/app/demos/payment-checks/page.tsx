import type { Metadata } from 'next';

import DemoPage from '../_shared/DemoPage';
import PaymentDemo from './PaymentDemo';

export const metadata: Metadata = {
  title: 'Payment checks: hold an AP2 mandate or an x402 request to a budget',
  description:
    'An agent is asked to pay by an AP2 style mandate and by an x402 style request. Each is checked against the budget its owner signed, before any money moves, by the Vouch Protocol core running in your browser.',
};

export default function PaymentPage() {
  return (
    <DemoPage
      current="/demos/payment-checks/"
      eyebrow="Payments"
      title="Check a payment against the budget before money moves."
      intro="You will hand an agent a signed budget, then check payment requests in the style of AP2 and x402 against it, and watch the ones outside it get refused."
      note="The two requests are short forms of an AP2 mandate and an x402 payment requirement: your code passes the amount, currency and payee to Vouch Protocol. Your payment system still moves the money."
      proved="A payment request is only a request. The budget the owner signed decides: the amount, the currency, the payee and the payer all have to fit."
    >
      <PaymentDemo />
    </DemoPage>
  );
}
