/**
 * The picture on the long sessions page: one night of work from 00:00 to
 * 08:00. Heartbeat ticks run along the bottom and a live pass band runs
 * above them. At 03:25 the agent tries a refund, which is on the card's ask
 * first list, so that one call waits for the owner while the rest goes on.
 *
 * Inline SVG with a text caption, so it works with no JavaScript. The SVG
 * scales to the width of the page.
 */

const ALLOW = '#3f7d55';

/** Hours on the axis, 0 to 8. */
const HOURS = [0, 1, 2, 3, 4, 5, 6, 7, 8];

/** x position of a time in hours, on a 0 to 800 axis with a 40 unit margin. */
const x = (hours: number) => 40 + hours * 90;

export default function LongSessionPicture() {
  const ticks: number[] = [];
  for (let t = 0; t <= 8; t += 0.25) ticks.push(t);
  const refund = 3 + 25 / 60;

  return (
    <figure className="max-w-[880px]" aria-labelledby="long-session-caption">
      <div className="mb-4 font-mono text-[0.72rem] font-semibold uppercase tracking-widest-2 text-ink-faint">
        One night of work, 00:00 to 08:00
      </div>

      <svg viewBox="0 0 800 210" className="w-full h-auto" role="img" aria-labelledby="long-session-caption">
        {/* Live pass band */}
        <rect x={x(0)} y={70} width={x(8) - x(0)} height={26} fill={ALLOW} opacity={0.16} />
        <text x={x(0) + 8} y={88} fontSize={13} fill={ALLOW} fontFamily="ui-monospace, monospace" fontWeight={600}>
          live pass: still allowed
        </text>

        {/* Work lane */}
        <text x={x(0)} y={40} fontSize={13} className="fill-ink-soft" fontFamily="ui-monospace, monospace">
          reads the inbox, writes drafts, tags messages
        </text>

        {/* The refund that waits */}
        <line x1={x(refund)} y1={50} x2={x(refund)} y2={150} stroke="rgb(var(--color-burgundy))" strokeWidth={2} />
        <rect x={x(refund) + 8} y={108} width={278} height={40} fill="rgb(var(--color-parchment))" stroke="rgb(var(--color-burgundy))" />
        <text x={x(refund) + 18} y={124} fontSize={12.5} fill="rgb(var(--color-burgundy))" fontFamily="ui-monospace, monospace" fontWeight={600}>
          03:25 refund: waits for your yes
        </text>
        <text x={x(refund) + 18} y={140} fontSize={12} className="fill-ink-soft" fontFamily="ui-monospace, monospace">
          the drafts and tags go on
        </text>

        {/* Heartbeat ticks */}
        {ticks.map((t) => (
          <line key={t} x1={x(t)} y1={164} x2={x(t)} y2={176} stroke={ALLOW} strokeWidth={2} />
        ))}
        <text x={x(0)} y={160} fontSize={12} fill={ALLOW} fontFamily="ui-monospace, monospace">
          heartbeats
        </text>

        {/* Axis */}
        <line x1={x(0)} y1={182} x2={x(8)} y2={182} stroke="currentColor" className="text-rule" strokeWidth={1} />
        {HOURS.map((h) => (
          <text
            key={h}
            x={x(h)}
            y={200}
            fontSize={12}
            textAnchor="middle"
            className="fill-ink-faint"
            fontFamily="ui-monospace, monospace"
          >
            {String(h).padStart(2, '0')}:00
          </text>
        ))}
      </svg>

      <figcaption id="long-session-caption" className="mt-4 text-[0.95rem] leading-relaxed text-ink-soft max-w-prose">
        All night the agent checks in, and each time it gets a fresh live pass. At 03:25 it asks to refund an
        order. Refunds are on the card&apos;s &ldquo;ask me first&rdquo; list, so that one call waits for your yes,
        and the rest of the work goes on. The heartbeat says it is alive. The guards say what it may do.
      </figcaption>
    </figure>
  );
}
