import React from 'react';
import type { FlowLane, FlowStep } from './concepts-data';

/**
 * A flow diagram: who does what, in order, and what travels between them.
 *
 * Plain HTML and inline SVG, so it works with no JavaScript. On a phone the
 * steps form one column. From the md breakpoint up, each side gets its own
 * lane, side by side, and the arrows cross between lanes. The steps are an
 * ordered list, so a screen reader reads the same story as text.
 */

const LANE_ORDER: FlowLane[] = ['owner', 'agent', 'server'];

export const LANE_LABEL: Record<FlowLane, string> = {
  owner: 'Owner',
  agent: "Agent's side",
  server: "Server's side",
};

/** `code` inside a step's words, an intro or an "At a glance" line. */
export function inline(text: string): React.ReactNode {
  return text.split(/(`[^`]+`)/g).map((part, i) =>
    part.startsWith('`') && part.endsWith('`') && part.length > 1 ? (
      <code key={i} className="[overflow-wrap:anywhere]">
        {part.slice(1, -1)}
      </code>
    ) : (
      <React.Fragment key={i}>{part}</React.Fragment>
    ),
  );
}

/**
 * The arrow from one step to the next, drawn across the columns it spans.
 * `from` and `to` are positions from 0 to 100 across the drawing.
 */
function Arrow({ from, to, label, quiet }: { from: number; to: number; label?: string; quiet?: boolean }) {
  const mid = (from + to) / 2;
  return (
    <div className="relative h-16" aria-hidden="true">
      <svg className="absolute inset-0 h-full w-full overflow-visible" viewBox="0 0 100 100" preserveAspectRatio="none">
        <path
          d={`M ${from} 0 V 50 H ${to} V 100`}
          fill="none"
          stroke="currentColor"
          strokeWidth={1.5}
          strokeDasharray={quiet ? '4 4' : undefined}
          vectorEffect="non-scaling-stroke"
          className={quiet ? 'text-ink-faint' : 'text-burgundy'}
        />
      </svg>
      <span
        className={`absolute bottom-[-0.35rem] -translate-x-1/2 text-[0.7rem] leading-none ${quiet ? 'text-ink-faint' : 'text-burgundy'}`}
        style={{ left: `${to}%` }}
      >
        &#9660;
      </span>
      {label && (
        <span
          className={
            quiet
              ? 'absolute top-1/2 -translate-x-1/2 -translate-y-1/2 w-max max-w-[90%] bg-parchment px-2 text-[0.85rem] italic leading-snug text-ink-soft text-center'
              : 'absolute top-1/2 -translate-x-1/2 -translate-y-1/2 w-max max-w-[90%] border border-burgundy bg-parchment px-2.5 py-1 font-mono text-[0.72rem] leading-snug text-burgundy text-center'
          }
          style={{ left: `${mid}%` }}
        >
          {label}
        </span>
      )}
    </div>
  );
}

export default function FlowDiagram({ steps, title, id }: { steps: FlowStep[]; title: string; id?: string }) {
  // One id per diagram, so two diagrams on a page never share a label.
  const flowId = id ?? `flow-${title.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '')}`;
  const lanes = LANE_ORDER.filter((lane) => steps.some((s) => s.lane === lane));
  const columns = lanes.length;
  const col = (lane: FlowLane) => lanes.indexOf(lane);
  const grid = { gridTemplateColumns: `repeat(${columns}, minmax(0, 1fr))` };

  return (
    <figure className="max-w-[880px]" aria-labelledby={flowId}>
      <figcaption id={flowId} className="eyebrow mb-5">
        {title}
      </figcaption>

      {columns > 1 && (
        <div className="hidden md:grid gap-x-6 mb-3" style={grid} aria-hidden="true">
          {lanes.map((lane) => (
            <div key={lane} className="eyebrow-faint text-center pb-2 border-b border-rule">
              {LANE_LABEL[lane]}
            </div>
          ))}
        </div>
      )}

      <ol className="list-none" role="list">
        {steps.map((step, i) => {
          const next = steps[i + 1];
          const here = col(step.lane);
          const there = next ? col(next.lane) : here;
          const first = Math.min(here, there);
          const span = Math.abs(here - there) + 1;
          const at = (c: number) => ((c - first + 0.5) / span) * 100;
          const label = step.sends ?? step.then;
          const quiet = step.sends === undefined;
          return (
            <li key={i} className="md:grid gap-x-6" style={grid}>
              <div
                className={`border bg-parchment-warm px-4 py-3 ${
                  step.lane === 'owner' ? 'border-burgundy border-l-4' : step.lane === 'server' ? 'border-ink-faint' : 'border-rule'
                }`}
                style={{ gridColumn: here + 1 }}
              >
                <div className="flex items-baseline gap-2 mb-1">
                  <span className="font-mono text-[0.75rem] font-semibold text-burgundy" aria-hidden="true">
                    {i + 1}
                  </span>
                  <span className={`eyebrow-faint ${columns > 1 ? 'md:sr-only' : ''}`}>{LANE_LABEL[step.lane]}</span>
                  <span className="sr-only">:</span>
                </div>
                <p className="text-ink leading-snug text-[0.98rem]">{inline(step.text)}</p>
                {step.no && (
                  <div className="mt-3 border-t border-dashed border-burgundy/60 pt-2 text-[0.9rem] leading-snug text-ink-soft">
                    <span className="font-mono text-[0.7rem] uppercase tracking-[0.14em] text-burgundy mr-2">
                      <span aria-hidden="true">&#8627; </span>No
                    </span>
                    <span className="sr-only">: it refuses with </span>
                    {step.no.map((reason, j) => (
                      <span key={reason}>
                        {j > 0 && <span> or </span>}
                        <code className="[overflow-wrap:anywhere]">{reason}</code>
                      </span>
                    ))}
                    {step.noNote && <span className="block mt-1">{inline(step.noNote)}</span>}
                  </div>
                )}
              </div>
              {next && (
                <>
                  <span className="sr-only">
                    {step.sends ? `It sends: ${step.sends}. ` : step.then ? `Then, ${step.then}. ` : ''}
                    Next: {LANE_LABEL[next.lane]}.
                  </span>
                  <div className="md:hidden">
                    <Arrow from={50} to={50} label={label} quiet={quiet} />
                  </div>
                  <div
                    className="hidden md:block"
                    style={{ gridColumn: `${first + 1} / span ${span}` }}
                  >
                    <Arrow from={at(here)} to={at(there)} label={label} quiet={quiet} />
                  </div>
                </>
              )}
            </li>
          );
        })}
      </ol>
    </figure>
  );
}
