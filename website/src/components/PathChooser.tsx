'use client';

import Link from 'next/link';
import { PATHS } from '@/app/start/paths-data';
import { useVisitorPath } from '@/lib/visitor-path';

/**
 * "What brings you here?" Four big cards, one per kind of visitor. Picking one
 * remembers the choice (when the browser allows it) and opens that path.
 */
export default function PathChooser({ showHeading = true }: { showHeading?: boolean }) {
  const [chosen, setChosen] = useVisitorPath();
  const chosenPath = PATHS.find((p) => p.id === chosen);

  return (
    <div>
      {showHeading && (
        <h2 className="font-serif font-semibold text-ink tracking-tight text-[1.6rem] md:text-[1.85rem] mb-2">
          What brings you here?
        </h2>
      )}
      <div className="min-h-[1.6rem] mb-6 font-mono uppercase text-[0.7rem] tracking-[0.14em] text-ink-faint">
        {chosenPath ? (
          <span>
            Your path:{' '}
            <Link href={`/start/${chosenPath.id}/`} className="text-burgundy no-underline border-b border-burgundy">
              {chosenPath.short}
            </Link>
            {' · '}
            <button
              type="button"
              onClick={() => setChosen(null)}
              className="uppercase tracking-[0.14em] text-ink-soft hover:text-burgundy border-b border-rule hover:border-burgundy"
            >
              change
            </button>
          </span>
        ) : (
          <span>Pick one. You can change it any time.</span>
        )}
      </div>
      <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {PATHS.map((path) => {
          const isChosen = path.id === chosen;
          return (
            <Link
              key={path.id}
              href={`/start/${path.id}/`}
              onClick={() => setChosen(path.id)}
              aria-current={isChosen ? 'true' : undefined}
              className={`group flex flex-col justify-between min-h-[9.5rem] p-6 border no-underline transition-colors ${
                isChosen
                  ? 'border-burgundy bg-burgundy/[0.05]'
                  : 'border-rule bg-parchment-warm hover:border-burgundy'
              }`}
            >
              <span className="font-serif font-semibold text-ink text-[1.35rem] leading-snug tracking-tight">
                {path.choice}
              </span>
              <span className="mt-4 flex items-end justify-between gap-3">
                <span className="font-mono uppercase text-[0.62rem] tracking-[0.14em] text-ink-faint leading-relaxed">
                  {path.hint}
                </span>
                <span aria-hidden="true" className="text-burgundy text-[1.2rem] leading-none transition-transform group-hover:translate-x-1">
                  &rarr;
                </span>
              </span>
            </Link>
          );
        })}
      </div>
    </div>
  );
}
