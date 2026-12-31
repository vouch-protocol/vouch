import ConceptBody from './ConceptBody';
import type { AtAGlance } from './concepts-data';
import { inline } from './FlowDiagram';

/**
 * A part's "At a glance" panel: the same five headings on every page, so a new reader
 * learns what the part does in under a minute.
 */
export default function AtAGlanceView({ card }: { card: AtAGlance }) {
  return (
    <div className="border border-rule bg-parchment-warm p-6 md:p-8">
      <div className="eyebrow mb-6">At a glance</div>

      <h2 className="font-serif font-semibold text-ink text-[1.15rem] tracking-tight mb-2">Its job</h2>
      <p className="text-ink-soft leading-relaxed mb-6">{inline(card.job)}</p>

      <h2 className="font-serif font-semibold text-ink text-[1.15rem] tracking-tight mb-2">Who runs it</h2>
      <p className="text-ink-soft leading-relaxed mb-6">{inline(card.who)}</p>

      <h2 className="font-serif font-semibold text-ink text-[1.15rem] tracking-tight mb-3">
        The questions it asks, and what you see on a no
      </h2>
      <div className="overflow-x-auto mb-2">
        <table className="w-full text-left text-[0.95rem] border-collapse">
          <thead>
            <tr className="border-b border-rule">
              <th className="py-2 pr-3 font-semibold text-ink w-8">#</th>
              <th className="py-2 pr-4 font-semibold text-ink">The question</th>
              <th className="py-2 font-semibold text-ink">On a no, you see</th>
            </tr>
          </thead>
          <tbody>
            {card.questions.map((q, i) => (
              <tr key={q.ask} className="border-b border-rule-light align-top">
                <td className="py-2 pr-3 text-burgundy font-semibold">{i + 1}</td>
                <td className="py-2 pr-4 text-ink-soft leading-relaxed">{q.ask}</td>
                <td className="py-2 text-ink-soft leading-relaxed">
                  {q.no.map((reason, j) => (
                    <span key={reason}>
                      {j > 0 && <span className="text-ink-soft"> or </span>}
                      <code className="[overflow-wrap:anywhere]">{reason}</code>
                    </span>
                  ))}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      {card.questionsNote && <ConceptBody body={card.questionsNote} />}

      <h2 className="font-serif font-semibold text-ink text-[1.15rem] tracking-tight mt-6 mb-2">
        What it does not do
      </h2>
      <ConceptBody body={card.notDo.map((line) => `- ${line}`).join('\n')} />

      <h2 className="font-serif font-semibold text-ink text-[1.15rem] tracking-tight mt-6 mb-2">
        The shortest working example
      </h2>
      <ConceptBody body={card.example} />
    </div>
  );
}
