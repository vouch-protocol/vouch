import { inline } from './FlowDiagram';

/**
 * What a part does not take care of, said plainly. Used on concept pages
 * only (never on the home page or in marketing copy).
 */
export default function NotCovered({ items }: { items: string[] }) {
  return (
    <aside className="max-w-prose border-l-2 border-burgundy bg-burgundy/[0.03] px-5 py-4" aria-label="What this does not cover">
      <div className="font-serif font-semibold text-ink text-[1.1rem] mb-2">What this does not cover</div>
      <ul className="list-disc list-outside ml-5 space-y-1.5 text-ink-soft text-[0.95rem] leading-relaxed">
        {items.map((item) => (
          <li key={item}>{inline(item)}</li>
        ))}
      </ul>
    </aside>
  );
}
