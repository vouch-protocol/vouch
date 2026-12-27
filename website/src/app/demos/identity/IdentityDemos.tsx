import React from 'react';

import Enrollment from './Enrollment';
import Recovery from './Recovery';
import ThresholdSigning from './ThresholdSigning';

/**
 * The three identity demos: enrolling and revoking a device, rebuilding a root
 * from recovery shares, and threshold signing. Each runs the Vouch Protocol
 * core in the browser.
 */

export default function IdentityDemos() {
  return (
    <>
      <section id="enrollment" className="border-b border-rule scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">§ I</span>
            <h2>Cross-device enrollment and revocation</h2>
          </div>
          <p className="eyebrow mb-6">One identity across your devices, and revoking one you lost · vouch.identity.fleet</p>
          <Enrollment />
        </div>
      </section>

      <section id="recovery" className="border-b border-rule scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">§ II</span>
            <h2>Root recovery</h2>
          </div>
          <p className="eyebrow mb-6">Rebuild the root from a threshold of Shamir shares · vouch.identity.recovery</p>
          <Recovery />
        </div>
      </section>

      <section id="threshold-signing" className="scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">§ III</span>
            <h2>Threshold signing</h2>
          </div>
          <p className="eyebrow mb-6">Any two of three custodians sign, and signing never puts the key back together · vouch.identity.threshold</p>
          <ThresholdSigning />
        </div>
      </section>
    </>
  );
}
