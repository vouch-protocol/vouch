import Link from 'next/link';

/**
 * Where each concept lives: three parties, what moves between them, and the
 * concepts under the party they belong to. With `highlight`, one concept is
 * lit and the rest is faded.
 *
 * Plain HTML and inline SVG, so it works with no JavaScript. The arrows have
 * two drawings with exact coordinates, one for phones and one for md and up.
 */

interface Chip {
  id: string;
  label: string;
  line: string;
}

interface Party {
  name: string;
  line: string;
  /** Background of the round figure. */
  disc: string;
  /** Colour of the edge on each chip. */
  edge: string;
  icon: JSX.Element;
  chips: Chip[];
}

const PARTIES: Party[] = [
  {
    name: 'Owner',
    line: 'The person or company in charge',
    disc: 'from-[#C8962E] to-[#9B6A12]',
    edge: 'border-l-gold',
    icon: (
      <>
        <circle cx="32" cy="22" r="11" fill="#fff" />
        <path d="M12 56c2-12 10-19 20-19s18 7 20 19z" fill="#fff" />
      </>
    ),
    chips: [
      { id: 'organisations', label: 'Organisation', line: 'root of trust' },
      { id: 'delegation', label: 'Grants', line: 'what an agent may do' },
      { id: 'swarms', label: 'Job cards', line: 'one yes for the job' },
      { id: 'revocation', label: 'Revocation', line: 'stop an agent' },
      { id: 'spending', label: 'Spending limits', line: 'a cap that holds' },
      { id: 'risky-actions', label: 'Risky actions', line: 'wait, then act' },
    ],
  },
  {
    name: 'AI agent',
    line: 'Does the work, signs every call',
    disc: 'from-[#9B4051] to-[#5C1F2C]',
    edge: 'border-l-burgundy',
    icon: (
      <>
        <rect x="13" y="20" width="38" height="30" rx="9" fill="#fff" />
        <circle cx="25" cy="35" r="4" fill="#7C2D3A" />
        <circle cx="39" cy="35" r="4" fill="#7C2D3A" />
        <path d="M32 20v-8" stroke="#fff" strokeWidth="3.5" strokeLinecap="round" />
        <circle cx="32" cy="10" r="3.5" fill="#fff" />
        <rect x="7" y="30" width="5" height="10" rx="2.5" fill="#fff" />
        <rect x="52" y="30" width="5" height="10" rx="2.5" fill="#fff" />
      </>
    ),
    chips: [
      { id: 'identity', label: 'Identity', line: 'its own DID' },
      { id: 'replicas', label: 'Copies', line: 'one DID each' },
      { id: 'keys', label: 'Keys', line: 'never leave it' },
      { id: 'signing', label: 'Signing', line: 'every call' },
      { id: 'heartbeats', label: 'Heartbeats', line: '"still me"' },
      { id: 'long-sessions', label: 'Long sessions', line: 'trusted all night' },
      { id: 'connect', label: 'vouch connect', line: 'for AI assistants' },
      { id: 'mcp-signer', label: 'MCP signer', line: 'signs for a model' },
      { id: 'sidecar', label: 'Sidecar', line: 'any language' },
      { id: 'post-quantum', label: 'Post-quantum', line: 'extra signatures' },
    ],
  },
  {
    name: 'Your tool',
    line: 'Database, API, server',
    disc: 'from-[#334155] to-[#0F172A]',
    edge: 'border-l-tool',
    icon: (
      <>
        <ellipse cx="32" cy="15" rx="18" ry="6" fill="#fff" />
        <path d="M14 15v30c0 3.3 8 6 18 6s18-2.7 18-6V15c0 3.3-8 6-18 6s-18-2.7-18-6z" fill="#fff" opacity=".92" />
        <path d="M14 27c0 3.3 8 6 18 6s18-2.7 18-6M14 38c0 3.3 8 6 18 6s18-2.7 18-6" stroke="#0F172A" strokeWidth="2" fill="none" opacity=".35" />
      </>
    ),
    chips: [
      { id: 'guards', label: 'Guard', line: 'at the door' },
      { id: 'policy', label: 'Policy', line: 'your rules' },
      { id: 'trust', label: 'Trust', line: 'whom to believe' },
      { id: 'signing', label: 'Verifying', line: 'checks the signature' },
      { id: 'heartbeats', label: 'Heartbeat check', line: 'is it live?' },
      { id: 'audit', label: 'Audit trail', line: 'what happened' },
      { id: 'refusals', label: 'Refusals', line: 'why, and what next' },
    ],
  },
];

interface Move {
  /** Party positions, 0 to 2. */
  from: number;
  to: number;
  label: string;
  detail: string;
  phoneLabel?: string;
  phoneDetail?: string;
  /** Concepts that light this arrow. */
  lit: string[];
}

const MOVES: Move[] = [
  {
    from: 0,
    to: 1,
    label: 'grant',
    detail: 'what it may do, and until when',
    phoneDetail: 'what it may do, until when',
    lit: ['identity', 'organisations', 'delegation', 'spending', 'swarms'],
  },
  {
    from: 1,
    to: 2,
    label: 'signed call',
    detail: 'with its grant attached',
    phoneDetail: 'grant attached',
    lit: ['identity', 'replicas', 'signing', 'trust', 'delegation', 'keys', 'policy', 'guards', 'connect', 'mcp-signer', 'sidecar', 'post-quantum', 'swarms'],
  },
  {
    from: 2,
    to: 1,
    label: 'yes, or a plain no',
    detail: 'a refusal says why',
    phoneLabel: 'yes or no',
    phoneDetail: 'no says why',
    lit: ['policy', 'guards', 'audit', 'refusals', 'spending', 'risky-actions', 'swarms', 'long-sessions'],
  },
  {
    from: 1,
    to: 2,
    label: 'heartbeat',
    detail: 'every minute: "still me"',
    phoneDetail: 'every minute',
    lit: ['heartbeats', 'replicas', 'long-sessions'],
  },
  { from: 0, to: 2, label: 'stop list', detail: 'agents it no longer trusts', lit: ['revocation', 'long-sessions'] },
];

interface Layout {
  width: number;
  /** Matches the gap between the three columns, so arrows meet their figures. */
  gap: number;
  row: number;
  /** How far an arrow starts from the centre of its column. */
  inset: number;
  /** Distance from the centre of the last column to the guard. */
  guard: number;
  bar: number;
  labelSize: number;
  detailSize: number;
}

const PHONE: Layout = { width: 372, gap: 6, row: 52, inset: 14, guard: 37, bar: 8, labelSize: 11, detailSize: 11.5 };
const WIDE: Layout = { width: 760, gap: 18, row: 50, inset: 17, guard: 43, bar: 8, labelSize: 13, detailSize: 14 };

function Arrows({ layout, highlight, className }: { layout: Layout; highlight?: string; className: string }) {
  const { width, gap, row, inset, guard, bar, labelSize, detailSize } = layout;
  const phone = layout === PHONE;
  const column = (width - 2 * gap) / 3;
  const centre = (i: number) => i * (column + gap) + column / 2;
  const gx = centre(2) - guard;
  const top = 22;
  const height = top + MOVES.length * row + 22;
  const guardLit = highlight === 'guards';

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className={`w-full h-auto ${className}`} aria-hidden="true" focusable="false">
      <text x={width / 2} y="10" textAnchor="middle" fontSize={phone ? 10 : 13} letterSpacing="2" className="font-mono font-semibold fill-ink-faint">
        WHAT MOVES
      </text>
      {MOVES.map((move, i) => {
        const y = top + i * row + row - 8;
        const back = move.to < move.from;
        const left = centre(Math.min(move.from, move.to)) + inset;
        const rightParty = Math.max(move.from, move.to);
        const right = rightParty === 2 ? gx - bar / 2 : centre(rightParty) - inset;
        const tip = back ? left : right;
        const base = back ? left + 11 : right - 11;
        let mid = (left + right) / 2;
        // Keep the words clear of the guard on a narrow screen.
        if (phone && move.from + move.to === 3) mid = Math.min(mid, gx - 48);
        const fill = back ? 'fill-ink-faint' : 'fill-burgundy';
        return (
          <g key={move.label} opacity={!highlight || move.lit.includes(highlight) ? 1 : 0.22}>
            <rect x={back ? base - 1 : left} y={y - 1.5} width={back ? right - base + 1 : base - left + 1} height="3" className={fill} />
            <polygon points={`${tip},${y} ${base},${y - 7} ${base},${y + 7}`} className={fill} />
            <text x={mid} y={y - 27} textAnchor="middle" fontSize={labelSize} className={`font-mono font-semibold ${fill}`}>
              {(phone && move.phoneLabel) || move.label}
            </text>
            <text x={mid} y={y - 11} textAnchor="middle" fontSize={detailSize} className="font-serif fill-ink-soft">
              {(phone && move.phoneDetail) || move.detail}
            </text>
          </g>
        );
      })}
      {guardLit && <rect x={gx - bar / 2 - 3} y="13" width={bar + 6} height={height - 28} rx="7" className="fill-gold" />}
      <rect x={gx - bar / 2} y="16" width={bar} height={height - 34} rx="4" className={guardLit ? 'fill-burgundy' : 'fill-tool'} />
      <text x={gx} y={height - 3} textAnchor="middle" fontSize={phone ? 9 : 13} letterSpacing="1.5" className={`font-mono font-bold ${guardLit ? 'fill-burgundy' : 'fill-tool'}`}>
        GUARD
      </text>
    </svg>
  );
}

function Here() {
  return (
    <span className="inline-block rounded bg-gold px-1.5 py-0.5 mb-1 font-mono font-bold uppercase text-[0.56rem] tracking-[0.1em] text-[#0F172A] whitespace-nowrap">
      You are here
    </span>
  );
}

export default function ConceptMap({ highlight }: { highlight?: string }) {
  const versionsLit = highlight === 'versions';

  return (
    // The negative margins give the three columns room inside the page gutters.
    <figure className="max-w-[960px] -ml-9 -mr-3 md:-ml-20 md:-mr-10 lg:mx-0" aria-labelledby="concept-map-title">
      <figcaption className="pl-9 pr-3 md:pl-20 md:pr-10 lg:px-0">
        {highlight ? (
          <span id="concept-map-title" className="eyebrow block mb-5">
            Where this lives
          </span>
        ) : (
          <>
            <h2 id="concept-map-title" className="font-serif font-semibold text-ink text-[1.6rem] tracking-tight mb-3">
              Where each piece lives
            </h2>
            <p className="text-ink-soft leading-relaxed max-w-prose mb-6">
              Every call has three parties. Each concept belongs to one of them, and the arrows show what travels
              between them.
            </p>
          </>
        )}
      </figcaption>

      <div className="rounded-[22px] bg-gradient-to-b from-parchment-warm to-parchment to-70% px-1.5 py-[18px] md:px-[22px] md:py-7">
        <div className="grid grid-cols-3 gap-x-1.5 md:gap-x-[22px] text-center" aria-hidden="true">
          {PARTIES.map((party) => (
            <div key={party.name}>
              <div className={`mx-auto mb-2 grid h-[70px] w-[70px] md:h-24 md:w-24 place-items-center rounded-full border-4 border-parchment bg-gradient-to-br shadow-lg ${party.disc}`}>
                <svg viewBox="0 0 64 64" className="h-[42px] w-[42px] md:h-[60px] md:w-[60px]" focusable="false">
                  {party.icon}
                </svg>
              </div>
              <div className="font-serif font-bold text-ink text-base md:text-[1.3rem]">{party.name}</div>
              <div className="mt-0.5 text-[0.72rem] md:text-[0.88rem] leading-tight text-ink-faint">{party.line}</div>
            </div>
          ))}
        </div>

        <div className="my-5 md:my-6">
          <Arrows layout={PHONE} highlight={highlight} className="md:hidden" />
          <Arrows layout={WIDE} highlight={highlight} className="hidden md:block" />
          <ol className="sr-only">
            {MOVES.map((move) => (
              <li key={move.label}>
                {PARTIES[move.from].name} to {PARTIES[move.to].name}: {move.label}, {move.detail}.
                {highlight && move.lit.includes(highlight) ? ' Part of this concept.' : ''}
              </li>
            ))}
          </ol>
        </div>

        <div className="grid grid-cols-3 items-start gap-x-1.5 md:gap-x-[22px]">
          {PARTIES.map((party) => (
            <ul key={party.name} role="list" aria-label={`${party.name}: ${party.line}`} className="flex list-none flex-col gap-1.5 md:gap-2">
              {party.chips.map((chip) => {
                const lit = highlight === chip.id;
                return (
                  <li key={chip.label}>
                    <Link
                      href={`/concepts/${chip.id}/`}
                      aria-current={lit ? 'page' : undefined}
                      className={`block rounded-[10px] border-l-4 px-2 py-[7px] md:px-3 md:py-[9px] no-underline focus-visible:outline focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-burgundy ${
                        lit
                          ? 'border-l-gold bg-burgundy text-parchment shadow-lg'
                          : highlight
                            ? 'border-l-rule bg-transparent text-ink-soft hover:bg-card'
                            : `${party.edge} bg-card text-ink shadow-sm`
                      }`}
                    >
                      {lit && <Here />}
                      <span className="block font-serif font-semibold text-[0.84rem] md:text-base leading-tight">{chip.label}</span>
                      <span className={`block mt-px text-[0.69rem] md:text-[0.82rem] leading-tight ${lit ? 'text-parchment' : highlight ? 'text-ink-soft' : 'text-ink-faint'}`}>
                        {chip.line}
                      </span>
                    </Link>
                  </li>
                );
              })}
            </ul>
          ))}
        </div>
      </div>

      <p className={`mt-3 text-center text-[0.85rem] text-ink-faint`}>
        {versionsLit && (
          <span className="block">
            <Here />
          </span>
        )}
        Across all three:{' '}
        <Link
          href="/concepts/versions/"
          aria-current={versionsLit ? 'page' : undefined}
          className={`font-semibold no-underline hover:underline ${versionsLit ? 'rounded bg-burgundy px-2 py-1 text-parchment' : 'text-ink'}`}
        >
          Versions and upgrades
        </Link>
      </p>
    </figure>
  );
}
