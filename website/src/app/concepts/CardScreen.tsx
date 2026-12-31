import { inline } from './FlowDiagram';

/**
 * A job card as the owner sees it before saying yes: the plain text screen
 * that `vouch job` prints, from the Vouch Protocol core's `job.show`.
 */
export default function CardScreen({ text, caption }: { text: string; caption: string }) {
  return (
    <figure className="max-w-prose">
      <div className="mb-3 font-mono text-[0.72rem] font-semibold uppercase tracking-widest-2 text-ink-faint">
        The job card you approve
      </div>
      <pre className="whitespace-pre-wrap overflow-x-auto border border-rule bg-card px-5 py-4 font-mono text-[0.8rem] leading-relaxed text-ink">
        {text}
      </pre>
      <figcaption className="mt-3 text-[0.95rem] leading-relaxed text-ink-soft">{inline(caption)}</figcaption>
    </figure>
  );
}
