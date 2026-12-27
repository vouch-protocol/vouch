/**
 * The picture on the copies page: one parent agent, three copies, each with
 * its own badge (its own DID and grant), and one copy cut off alone.
 *
 * Plain HTML and inline SVG, so it works with no JavaScript. On a phone the
 * copies stack in one column; from the md breakpoint up they sit side by side
 * under the parent, joined by one line each.
 */

interface Copy {
  name: string;
  did: string;
  cut?: boolean;
}

const COPIES: Copy[] = [
  { name: 'Copy 1', did: 'did:key:z6Mkp…7Fq' },
  { name: 'Copy 2', did: 'did:key:z6Mks…Kt2' },
  { name: 'Copy 3', did: 'did:key:z6Mkj…cqh', cut: true },
];

const ALLOW = '#3f7d55';

function Badge({ cut }: { cut?: boolean }) {
  return (
    <svg viewBox="0 0 40 44" className="h-10 w-9 shrink-0" aria-hidden="true" focusable="false">
      <path
        d="M20 2 L37 8 V21 C37 32 29.5 39 20 42 C10.5 39 3 32 3 21 V8 Z"
        className={cut ? 'fill-parchment stroke-burgundy' : 'fill-burgundy stroke-burgundy'}
        strokeWidth="2.5"
        strokeDasharray={cut ? '4 3' : undefined}
      />
      {cut ? (
        <path d="M13 15 L27 29 M27 15 L13 29" className="stroke-burgundy" strokeWidth="3" strokeLinecap="round" />
      ) : (
        <path d="M12 22 L18 28 L29 16" stroke="#fff" strokeWidth="3.2" fill="none" strokeLinecap="round" strokeLinejoin="round" />
      )}
    </svg>
  );
}

/** The lines from the parent down to the three copies, on a wide screen. */
function Branches() {
  // Column centres of a three-column grid with gap-5 (1.25rem): close enough
  // at every width, since the line only has to land on the card's top edge.
  const xs = [16.4, 50, 83.6];
  return (
    <svg viewBox="0 0 100 60" preserveAspectRatio="none" className="hidden md:block h-16 w-full" aria-hidden="true" focusable="false">
      {xs.map((x, i) => (
        <path
          key={x}
          d={`M 50 0 V 30 H ${x} V 60`}
          fill="none"
          stroke="currentColor"
          strokeWidth={1.5}
          vectorEffect="non-scaling-stroke"
          strokeDasharray={i === 2 ? '4 4' : undefined}
          className={i === 2 ? 'text-ink-faint' : 'text-burgundy'}
        />
      ))}
    </svg>
  );
}

export default function ReplicaPicture() {
  return (
    <figure className="max-w-[880px]" aria-labelledby="replica-picture-caption">
      <div className="mb-4 font-mono text-[0.72rem] font-semibold uppercase tracking-widest-2 text-ink-faint">
        One agent, three copies
      </div>

      <div className="mx-auto max-w-sm border border-rule bg-card px-5 py-4 text-center">
        <div className="text-[0.7rem] font-mono uppercase tracking-wider-2 text-ink-faint">Parent agent</div>
        <div className="mt-1 font-mono text-[0.85rem] text-ink [overflow-wrap:anywhere]">did:key:z6MkoEz…4iz</div>
        <div className="mt-1 text-[0.95rem] text-ink-soft">may read customers</div>
      </div>

      <Branches />
      <div className="md:hidden flex flex-col items-center py-2" aria-hidden="true">
        <span className="h-6 w-px bg-burgundy" />
        <span className="border border-burgundy bg-parchment px-2.5 py-1 font-mono text-[0.72rem] text-burgundy">
          a grant for each copy
        </span>
        <span className="h-6 w-px bg-burgundy" />
      </div>
      <div className="hidden md:flex justify-center -mt-11 mb-6" aria-hidden="true">
        <span className="border border-burgundy bg-parchment px-2.5 py-1 font-mono text-[0.72rem] text-burgundy">
          a grant for each copy
        </span>
      </div>

      <ul className="grid gap-5 md:grid-cols-3">
        {COPIES.map((copy) => (
          <li
            key={copy.name}
            className={`flex gap-3 border px-4 py-4 ${copy.cut ? 'border-dashed border-burgundy bg-burgundy/[0.03]' : 'border-rule bg-card'}`}
          >
            <Badge cut={copy.cut} />
            <div className="min-w-0">
              <div className="font-serif font-semibold text-ink">{copy.name}</div>
              <div className="font-mono text-[0.78rem] text-ink-soft [overflow-wrap:anywhere]">{copy.did}</div>
              {copy.cut ? (
                <>
                  <div className="mt-2 font-mono text-[0.72rem] font-semibold text-burgundy">✕ CUT OFF ALONE</div>
                  <div className="mt-1 text-[0.9rem] leading-snug text-ink-soft">It is stopped on its own. Copies 1 and 2 keep working.</div>
                </>
              ) : (
                <>
                  <div className="mt-2 font-mono text-[0.72rem] font-semibold" style={{ color: ALLOW }}>
                    ✓ READS CUSTOMERS
                  </div>
                  <div className="mt-1 text-[0.9rem] leading-snug text-ink-soft">No more than the parent. It can&apos;t pass this on.</div>
                </>
              )}
            </div>
          </li>
        ))}
      </ul>

      <figcaption id="replica-picture-caption" className="mt-5 text-[0.95rem] leading-relaxed text-ink-soft max-w-prose">
        Each copy has its own DID and its own grant from the parent. A server sees three badges, so it can tell the
        copies apart, and it can stop one without touching the others.
      </figcaption>
    </figure>
  );
}
