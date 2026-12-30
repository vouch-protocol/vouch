'use client';

import React, { useEffect, useState } from 'react';

import styles from './RoboticsDemos.module.css';

/**
 * Four safe defaults of the robot checks, run for real in the browser: keys,
 * signatures, verdicts and liveness all come from the WebAssembly core. A step
 * whose behavior is newer than the loaded core says so and runs nothing.
 */

const ALLOW = '#3f7d55';
const DENY = 'rgb(var(--color-burgundy))';

type Core = typeof import('@vouch-protocol-official/core-wasm');
type Line = { ok: boolean; badge: string; text: string };

const LIMITS = { maxForceN: 40, maxSpeedMps: 2, maxSpeedNearHumansMps: 0.5 };
const INTERVAL = 10;
const iso = (ms: number) => new Date(ms).toISOString().replace(/\.\d{3}Z$/, 'Z');
const newKey = (core: Core) =>
  JSON.parse(core.generateEd25519()) as { seed_b64: string; public_b64: string; did_key: string };
const digestOf = (core: Core, scope: typeof LIMITS | null) =>
  JSON.parse(core.roboticsMotionDigest(JSON.stringify({ scope, samples: [{ speedMps: 0.4, forceN: 10 }] })));

/** The safe defaults arrived together: a core that has them reports scopeChecked. */
const hasSafeDefaults = (core: Core) => 'scopeChecked' in digestOf(core, null);

/** Sign a speed limit, then check one 1.2 m/s move against it. */
function checkMove(core: Core, nearHumans?: boolean): Line[] {
  const operator = newKey(core);
  const robot = 'did:web:robot.example';
  const now = Date.now();
  const scope = core.roboticsBuildScope(
    operator.seed_b64,
    JSON.stringify({
      issuerDid: operator.did_key,
      subjectDid: robot,
      ...LIMITS,
      validFrom: iso(now),
      validUntil: iso(now + 3600_000),
    }),
  );
  const move = { speedMps: 1.2, forceN: 10, ...(nearHumans === undefined ? {} : { nearHumans }) };
  const result = JSON.parse(
    core.roboticsCheckAction(scope, JSON.stringify(move), operator.public_b64, operator.did_key, robot, iso(now)),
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
  const robot = newKey(core);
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
    }),
  );
  // The core returns "null" when the signature or the signer does not check out.
  const checked = core.roboticsVerifyHeartbeat(heartbeat, robot.public_b64, robot.did_key, iso(now));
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
  isNew: boolean;
  run: (core: Core) => Line[];
  proved: (lines: Line[]) => string | null;
}> = [
  {
    title: '1. Nobody said whether a person is near',
    setup: 'The signed limit is 2 m/s, or 0.5 m/s near people. The robot asks to move at 1.2 m/s and leaves "near people" out.',
    button: 'Check the move',
    isNew: true,
    run: (core) => checkMove(core),
    proved: ([a]) =>
      a.ok ? null : 'You proved that a move which does not say whether a person is near gets the slower near-people limit.',
  },
  {
    title: '2. Someone said no person is near',
    setup: 'Same signed limit and same 1.2 m/s move, this time with an explicit "not near people".',
    button: 'Check the move',
    isNew: false,
    run: (core) => checkMove(core, false),
    proved: ([a]) => (a.ok ? 'You proved that an explicit "not near people" lifts the near-people limit.' : null),
  },
  {
    title: '3. Nobody checked the moves',
    setup: 'Two signed heartbeats report the same calm move. One was checked against the robot’s limits, one was not.',
    button: 'Send both heartbeats',
    isNew: true,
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
    isNew: true,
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

function Step({ step, core, safe }: { step: (typeof STEPS)[number]; core: Core | null; safe: boolean }) {
  const [lines, setLines] = useState<Line[]>([]);
  const [error, setError] = useState('');
  const waiting = core !== null && step.isNew && !safe;
  const proved = lines.length ? step.proved(lines) : null;

  return (
    <div className={styles.step}>
      <h3 className="font-serif font-semibold text-ink text-[1.15rem]">{step.title}</h3>
      <p className="text-ink-soft text-[0.95rem] leading-relaxed">{step.setup}</p>
      {waiting ? (
        <div className={styles.mono}>Available after the next release of the browser core. Nothing runs here yet.</div>
      ) : (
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
      )}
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
  const [safe, setSafe] = useState(false);
  const [failed, setFailed] = useState(false);

  useEffect(() => {
    let cancelled = false;
    (async () => {
      try {
        const mod = await import('@vouch-protocol-official/core-wasm');
        await mod.default();
        const newer = hasSafeDefaults(mod);
        if (!cancelled) {
          setSafe(newer);
          setCore(mod);
        }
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
          <Step key={step.title} step={step} core={core} safe={safe} />
        ))}
      </div>
    </>
  );
}
