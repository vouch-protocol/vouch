/**
 * The picture on the swarms page: you at the top with the job card, the lead
 * agent under you, its helpers under it, and one helper of a helper. Every
 * agent counts against the same two meters on the right, and one helper is
 * refused a call that is not on the card while the others keep working. The
 * agents' tools sit on three servers, and all three count at one counter, so
 * one stop reaches them all.
 *
 * Plain HTML and inline SVG, so it works with no JavaScript. On a phone the
 * meters sit under the tree.
 */

const ALLOW = '#3f7d55';

interface Member {
  name: string;
  note: string;
  refused?: boolean;
  server: string;
}

const HELPERS: Member[] = [
  { name: 'Helper 1', note: 'looks up customers', server: 'server B' },
  { name: 'Helper 2', note: 'refused: payroll is not on the card', refused: true, server: 'server C' },
  { name: 'Helper 3', note: 'looks up customers', server: 'server B' },
];

function Box({ name, note, refused, server, small }: Member & { small?: boolean }) {
  return (
    <div
      className={`border px-3 py-2 text-center ${refused ? 'border-burgundy bg-burgundy/[0.04]' : 'border-rule bg-card'} ${small ? 'min-w-[8rem]' : 'min-w-[10rem]'}`}
    >
      <div className="font-serif font-semibold text-ink text-[0.98rem]">{name}</div>
      <div
        className="mt-0.5 font-mono text-[0.68rem] font-semibold uppercase tracking-wider-2 leading-snug"
        style={{ color: refused ? 'rgb(var(--color-burgundy))' : ALLOW }}
      >
        {refused ? '✕ ' : '✓ '}
        {note}
      </div>
      <div className="mt-0.5 font-mono text-[0.66rem] text-ink-faint">tools on {server}</div>
    </div>
  );
}

function Down() {
  return <span className="mx-auto block h-5 w-px bg-burgundy" aria-hidden="true" />;
}

function Meter({ label, used, of, full }: { label: string; used: number; of: number; full?: boolean }) {
  const pct = Math.round((used / of) * 100);
  return (
    <div className="border border-rule bg-card px-4 py-3">
      <div className="flex items-baseline justify-between gap-3">
        <span className="font-serif font-semibold text-ink">{label}</span>
        <span className="font-mono text-[0.85rem] text-ink">
          {used} of {of}
          {full ? ', full' : ''}
        </span>
      </div>
      <div className="mt-2 h-2 w-full bg-rule-light" aria-hidden="true">
        <div className="h-2" style={{ width: `${pct}%`, background: full ? 'rgb(var(--color-burgundy))' : ALLOW }} />
      </div>
    </div>
  );
}

export default function SwarmPicture() {
  return (
    <figure className="max-w-[880px]" aria-labelledby="swarm-picture-caption">
      <div className="mb-4 font-mono text-[0.72rem] font-semibold uppercase tracking-widest-2 text-ink-faint">
        One job card, one family, one set of limits
      </div>

      <div className="grid gap-8 md:grid-cols-[minmax(0,1fr)_16rem] md:items-start">
        <div className="flex flex-col items-center">
          <div className="border border-gold bg-parchment-warm px-4 py-2 text-center">
            <div className="font-serif font-semibold text-ink">You</div>
            <div className="mt-0.5 font-mono text-[0.7rem] text-ink-soft">signed the job card once</div>
          </div>
          <Down />
          <Box name="Lead agent" note="fixes the bug, sends the email" server="server A" />
          <Down />
          <ul className="grid w-full gap-3 sm:grid-cols-3">
            {HELPERS.map((h, i) => (
              <li key={h.name} className="flex flex-col items-center">
                <Box {...h} small />
                {i === 0 && (
                  <>
                    <Down />
                    <Box name="Helper 1a" note="looks up customers" server="server C" small />
                  </>
                )}
              </li>
            ))}
          </ul>
        </div>

        <div className="flex flex-col gap-3">
          <div className="font-mono text-[0.7rem] font-semibold uppercase tracking-wider-2 text-ink-faint">
            One counter for all five, on every server
          </div>
          <Meter label="customers" used={14} of={20} />
          <Meter label="emails" used={1} of={1} full />
          <p className="text-[0.9rem] leading-snug text-ink-soft">Everything else is refused.</p>
          <div className="border border-burgundy bg-burgundy/[0.04] px-4 py-3 text-[0.9rem] leading-snug text-ink">
            One stop from you: servers A, B and C all refuse the job&apos;s next call.
          </div>
        </div>
      </div>

      <figcaption id="swarm-picture-caption" className="mt-5 text-[0.95rem] leading-relaxed text-ink-soft max-w-prose">
        Every agent in the family signs its own calls with its own key, and every call counts against the same
        meters, whichever server its tool sits on. Twenty helpers get 20 customer look-ups between them, never 20
        each. Helper 2 tried something that is not on the card. That one call was refused, and the rest of the family
        kept working. One stop reaches every server at its next call.
      </figcaption>
    </figure>
  );
}
