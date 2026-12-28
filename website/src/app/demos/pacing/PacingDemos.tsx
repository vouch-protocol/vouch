import React from 'react';

import Review from './Review';
import SafetyLines from './SafetyLines';
import Wait from './Wait';

/**
 * Three pacing demos: a wait anyone can check, safety thresholds fixed before
 * testing, and human review behind machine work. Each runs the Vouch Protocol
 * core in the browser.
 */

export default function PacingDemos() {
  return (
    <>
      <section id="wait" className="border-b border-rule scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">§ I</span>
            <h2>A wait anyone can check</h2>
          </div>
          <p className="eyebrow mb-6">A bigger step up waits longer, and the wait cannot be faked · vouch.profiles.pacing.fuse</p>
          <Wait />
        </div>
      </section>

      <section id="safety-lines" className="border-b border-rule scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">§ II</span>
            <h2>Safety thresholds fixed before testing</h2>
          </div>
          <p className="eyebrow mb-6">Commit to the lines first, open one later, keep the rest hidden · vouch.profiles.pacing.redline</p>
          <SafetyLines />
        </div>
      </section>

      <section id="review" className="scroll-mt-24">
        <div className="container-wide py-16">
          <div className="section-heading">
            <span className="num">§ III</span>
            <h2>Human review behind machine work</h2>
          </div>
          <p className="eyebrow mb-6">Enough signed review hours for each step, and each hour counts once · vouch.profiles.pacing.oversight</p>
          <Review />
        </div>
      </section>
    </>
  );
}
