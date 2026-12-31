'use client';

import React, { useEffect, useState } from 'react';

import { mldsaKeysOf, newIdentity, type Identity } from '../_shared/wasm';
import styles from './RoboticsDemos.module.css';

/**
 * Four safe defaults of the robot checks, run for real in the browser: keys,
 * signatures, verdicts and liveness all come from the WebAssembly core. Each
 * credential is signed with Ed25519 and ML-DSA, and both are checked.
 */

const ALLOW = '#3f7d55';
const DENY = 'rgb(var(--color-burgundy))';

type Core = typeof import('@vouch-protocol-official/core-wasm');
type Line = { ok: boolean; badge: string; text: string };

const LIMITS = { maxForceN: 40, maxSpeedMps: 2, maxSpeedNearHumansMps: 0.5 };
const INTERVAL = 10;
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
/** The signer's ML-DSA key pair, as a robot credential's params take it. */
const mldsaPair = (by: Identity) => ({ mldsaSecretKey: by.mldsa.secret_b64, mldsaPublicKey: by.mldsa.public_b64 });
const digestOf = (core: Core, scope: typeof LIMITS | null) =>
  JSON.parse(core.roboticsMotionDigest(JSON.stringify({ scope, samples: [{ speedMps: 0.4, forceN: 10 }] })));

/** Sign a speed limit, then check one 1.2 m/s move against it. */
function checkMove(core: Core, nearHumans?: boolean): Line[] {
  const operator = newIdentity(core);
  const robot = 'did:web:robot.example';
  const now = Date.now();
  const scope = core.roboticsBuildScope(
    operator.seed_b64,
    JSON.stringify({
      issuerDid: operator.did_key,
      subjectDid: robot,
      ...LIMITS,
      ...mldsaPair(operator),
      validFrom: iso(now),
      validUntil: iso(now + 3600_000),
    }),
  );
  const move = { speedMps: 1.2, forceN: 10, ...(nearHumans === undefined ? {} : { nearHumans }) };
  const result = JSON.parse(
    core.roboticsCheckAction(
      scope,
      JSON.stringify(move),
      operator.public_b64,
      operator.did_key,
      robot,
      iso(now),
      JSON.stringify({ mldsaKeys: mldsaKeysOf(operator) }),
    ),
  ) as { ok: boolean; reasons: string[] };
  return [
    {
      ok: result.ok,
      badge: result.ok ? '✓ ALLOW' : '✕ DENY',
      text: `${JSON.stringify(move)} → ${result.ok ? 'inside the signed limits' : result.reasons.join('; ')}`,
    },
  ];
}

/** Sign a heartbeat carrying `digest`, then ask whether the robot is live `after` seconds later. */
function liveAfter(core: Core, digest: unknown, after: number): boolean {
  const robot = newIdentity(core);
  const now = Date.now();
  const heartbeat = core.roboticsBuildHeartbeat(
    robot.seed_b64,
    JSON.stringify({
      robotDid: robot.did_key,
      sessionId: 'demo',
      intervalIndex: 1,
      intervalSeconds: INTERVAL,
      motionDigest: digest,
      validFrom: iso(now),
      ...mldsaPair(robot),
    }),
  );
  // The core returns "null" when a signature or the signer does not check out.
  const checked = core.roboticsVerifyHeartbeat(
    heartbeat,
    robot.public_b64,
    robot.did_key,
    iso(now),
    JSON.stringify({ mldsaKeys: mldsaKeysOf(robot) }),
  );
  if (!checked || checked === 'null') {
    throw new Error('The heartbeat signature did not check out.');
  }
  return JSON.parse(
    core.roboticsCall(
      'is_live_params',
      JSON.stringify({ params: { credential: JSON.parse(heartbeat), now: iso(now + after * 1000) } }),
    ),
  ) as boolean;
}

const liveLine = (live: boolean, text: string): Line => ({ ok: live, badge: live ? '✓ LIVE' : '✕ NOT LIVE', text });

const STEPS: Array<{
  title: string;
  setup: string;
  button: string;
  run: (core: Core) => Line[];
  proved: (lines: Line[]) => string | null;
}> = [
  {
    title: '1. Nobody said whether a person is near',
    setup: 'The signed limit is 2 m/s, or 0.5 m/s near people. The robot asks to move at 1.2 m/s and leaves "near people" out.',
    button: 'Check the move',
    run: (core) => checkMove(core),
    proved: ([a]) =>
      a.ok ? null : 'You proved that a move which does not say whether a person is near gets the slower near-people limit.',
  },
  {
    title: '2. Someone said no person is near',
    setup: 'Same signed limit and same 1.2 m/s move, this time with an explicit "not near people".',
    button: 'Check the move',
    run: (core) => checkMove(core, false),
    proved: ([a]) => (a.ok ? 'You proved that an explicit "not near people" lifts the near-people limit.' : null),
  },
  {
    title: '3. Nobody checked the moves',
    setup: 'Two signed heartbeats report the same calm move. One was checked against the robot’s limits, one was not.',
    button: 'Send both heartbeats',
    run: (core) => [
      liveLine(liveAfter(core, digestOf(core, null), 1), 'moves not checked against any limits'),
      liveLine(liveAfter(core, digestOf(core, LIMITS), 1), 'moves checked against the limits'),
    ],
    proved: ([unchecked, checked]) =>
      !unchecked.ok && checked.ok ? 'You proved that a robot counts as live only when its moves were checked.' : null,
  },
  {
    title: '4. Two missed heartbeats',
    setup: `The robot signs one heartbeat, due every ${INTERVAL} seconds, then goes quiet.`,
    button: 'Let time pass',
    run: (core) => {
      const digest = digestOf(core, LIMITS);
      return [
        liveLine(liveAfter(core, digest, 15), '15 seconds later, 1 heartbeat missed'),
        liveLine(liveAfter(core, digest, 25), '25 seconds later, 2 heartbeats missed'),
      ];
    },
    proved: ([one, two]) =>
      one.ok && !two.ok ? 'You proved that a robot which misses 2 heartbeats stops counting as live.' : null,
  },
];

function Step({ step, core }: { step: (typeof STEPS)[number]; core: Core | null }) {
  const [lines, setLines] = useState<Line[]>([]);
  const [error, setError] = useState('');
  const proved = lines.length ? step.proved(lines) : null;

  return (
    <div className={styles.step}>
      <h3 className="font-serif font-semibold text-ink text-[1.15rem]">{step.title}</h3>
      <p className="text-ink-soft text-[0.95rem] leading-relaxed">{step.setup}</p>
      <button
        className={styles.radio}
        disabled={!core}
        onClick={() => {
          if (!core) return;
          try {
            setLines(step.run(core));
            setError('');
          } catch (e) {
            setLines([]);
            setError(e instanceof Error ? e.message : String(e));
          }
        }}
      >
        {step.button}
      </button>
      <div aria-live="polite" className="flex flex-col gap-3 empty:hidden">
        {lines.map((line) => (
          <div key={line.text} className={styles.result}>
            <span className={styles.badge} style={{ color: line.ok ? ALLOW : DENY, borderColor: line.ok ? ALLOW : DENY }}>
              {line.badge}
            </span>
            <span className={styles.reason}>{line.text}</span>
          </div>
        ))}
        {proved && <p className="text-ink text-[0.95rem] leading-relaxed">{proved}</p>}
        {error && <div className={styles.mono}>The check could not run: {error}</div>}
      </div>
    </div>
  );
}

export default function SafeDefaults() {
  const [core, setCore] = useState<Core | null>(null);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const mod = await import('@vouch-protocol-official/core-wasm');
        await mod.default();
        if (!cancelled) setCore(mod);
      } catch {
        if (!cancelled) setFailed(true);
      }
    })();
    return () => {
      cancelled = true;
    };
  }, []);

  return (
    <>
      <p className="text-ink-soft leading-relaxed mb-5 max-w-prose">
        When something is left unsaid, the robot takes the careful answer. Each step below signs and checks for real in
        your browser, with throwaway keys made for that one click.
      </p>
      {failed && <div className={styles.mono}>The WebAssembly core could not load, so nothing was signed or checked.</div>}
      <div className={styles.steps}>
        {STEPS.map((step) => (
          <Step key={step.title} step={step} core={core} />
        ))}
      </div>
    </>
  );
}
