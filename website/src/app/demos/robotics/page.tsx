import type { Metadata } from 'next';

import RoboticsDemos from './RoboticsDemos';
import DemoNav from '../DemoNav';
import TryIt from '../TryIt';

export const metadata: Metadata = {
  title: 'Robotics interactive demos',
  description:
    'See Vouch Protocol robotics controls run in the browser: a robot that opens a door with a grant the door authorizes offline, a fused world model bound to the exact sensor frames that made it, a worn robot that narrows its own force and speed envelope as it degrades, bystander consent bound to a single capture, who or what was in control across a teleoperation handoff, operating-domain conformance, swarm accountability, a safe robot-to-human handover, a regulatory evidence pack checked against all five conformance profiles, a VLA accountability loop with a pre-actuation gate and a tamper-evident black box, and safe robot defaults you can sign and check yourself.',
};

export default function RoboticsDemosPage() {
  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">Support · Robotics demos</div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            Watch a robot stay in bounds.
          </h1>
          <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
            A robot acts in the physical world, so the questions get sharper: what is it allowed to touch, is the world it
            sees real, and is it still fit to do the job. Vouch Protocol answers each with a credential the robot or the resource
            can check on the spot. See them below on the real credential shapes, ending with safe defaults you can run yourself.
          </p>
          <p className="footnote mt-5">
            Every illustrated verdict here mirrors the shipped SDK modules
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.robotics.access</code>,
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.robotics.fusion</code>,
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.robotics.wear</code>,
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.robotics.consent</code>,
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.robotics.teleop</code>,
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.robotics.odd</code>,
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.robotics.swarm</code>,
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.robotics.handover</code>, and
            {' '}<code className="font-mono text-[0.85em]">vouch.profiles.robotics.conformance</code>. Disclosed as PAD-087 through PAD-102.
          </p>
        </div>
      </section>

      <RoboticsDemos />

      <section>
        <div className="container-wide py-16">
          <div className="border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4 max-w-prose">
            <p className="text-ink-soft text-[0.95rem] leading-relaxed">
              <strong className="text-ink">Build it yourself.</strong> Each demo maps to the same functions the SDK ships
              in Python, TypeScript, Go, and the Rust core:
              {' '}<code className="font-mono text-[0.85em]">authorize_access</code>,
              {' '}<code className="font-mono text-[0.85em]">verify_fused_attestation</code>,
              {' '}<code className="font-mono text-[0.85em]">attenuate_for_wear</code>,
              {' '}<code className="font-mono text-[0.85em]">verify_consent_evidence</code>,
              {' '}<code className="font-mono text-[0.85em]">verify_control_chain</code>,
              {' '}<code className="font-mono text-[0.85em]">verify_odd_conformance</code>,
              {' '}<code className="font-mono text-[0.85em]">verify_collective_action</code>,
              {' '}<code className="font-mono text-[0.85em]">verify_human_handover</code>,
              {' '}<code className="font-mono text-[0.85em]">check_conformance</code>,
              {' '}<code className="font-mono text-[0.85em]">check_physical_action</code>, and
              {' '}<code className="font-mono text-[0.85em]">verify_blackbox_chain</code>. See the{' '}
              <a href="/robotics/" className="prose-link">robotics overview</a> and the{' '}
              <a href="/help/" className="prose-link">guides</a> for the full walkthrough.
            </p>
          </div>
        </div>
      </section>
      <TryIt slug="robotics" />
      <DemoNav current="/demos/robotics/" />
    </>
  );
}
