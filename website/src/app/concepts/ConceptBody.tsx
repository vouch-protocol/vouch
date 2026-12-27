import React from 'react';
import Link from 'next/link';
import CodeBlock from '@/components/CodeBlock';

/**
 * Render the markdown-lite of a concept page: ## headings, paragraphs,
 * **bold**, `code`, [text](url), bullet and numbered lists, and code fences.
 * Code fences are taken out first, so blank lines inside them are kept.
 */
export default function ConceptBody({ body }: { body: string }) {
  const trimmed = body.trim();
  const out: React.ReactNode[] = [];
  const fence = /```(\w+)?\n([\s\S]*?)\n```/g;
  let last = 0;
  let match: RegExpExecArray | null;
  let n = 0;
  const pushText = (text: string) => {
    text
      .split(/\n\n+/)
      .map((b) => b.trim())
      .filter(Boolean)
      .forEach((block) => out.push(renderBlock(block, `b${n++}`)));
  };
  while ((match = fence.exec(trimmed)) !== null) {
    if (match.index > last) pushText(trimmed.slice(last, match.index));
    out.push(<CodeBlock key={`c${n++}`} code={match[2]} language={match[1]} />);
    last = match.index + match[0].length;
  }
  if (last < trimmed.length) pushText(trimmed.slice(last));
  return <>{out}</>;
}

function slug(text: string): string {
  return text
    .toLowerCase()
    .replace(/[^a-z0-9]+/g, '-')
    .replace(/^-|-$/g, '');
}

function renderBlock(block: string, key: string): React.ReactNode {
  const h2 = block.match(/^## (.+)$/);
  if (h2) {
    const text = h2[1].replace(/`/g, '');
    return (
      <h2
        key={key}
        id={slug(text)}
        className="font-serif font-semibold text-ink text-[1.4rem] tracking-tight mt-12 mb-4 pb-2 border-b border-rule-light scroll-mt-24"
      >
        {renderInline(h2[1])}
      </h2>
    );
  }

  const rows = block.split('\n');
  if (rows.length >= 3 && rows.every((r) => r.trim().startsWith('|')) && /^\|[\s|:-]+\|$/.test(rows[1].trim())) {
    // A markdown table: a header row, a |---| row, then the body rows.
    const cells = (r: string) => r.trim().replace(/^\||\|$/g, '').split('|').map((c) => c.trim());
    const head = cells(rows[0]);
    return (
      <div key={key} className="overflow-x-auto my-4">
        <table className="w-full text-left text-[0.95rem] border-collapse">
          <thead>
            <tr className="border-b border-rule">
              {head.map((c, i) => (
                <th key={i} className="py-2 pr-4 font-semibold text-ink">{renderInline(c)}</th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.slice(2).map((r, ri) => (
              <tr key={ri} className="border-b border-rule-light align-top">
                {cells(r).map((c, ci) => (
                  <td key={ci} className={`py-2 pr-4 leading-relaxed ${ci === 0 ? 'text-ink font-semibold' : 'text-ink-soft'}`}>
                    {renderInline(c)}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    );
  }

  const list = /^([-*]|\d+\.)\s/.test(block) ? block.replace(/\n[ \t]+(?=\S)/g, ' ') : block;
  const lines = list.split('\n');

  if (lines.every((l) => /^[-*]\s/.test(l.trim()))) {
    return (
      <ul key={key} className="list-disc list-outside ml-5 my-4 space-y-2 text-ink-soft">
        {lines.map((l, i) => (
          <li key={i} className="leading-relaxed">
            {renderInline(l.replace(/^[-*]\s/, '').trim())}
          </li>
        ))}
      </ul>
    );
  }

  if (lines.every((l) => /^\d+\.\s/.test(l.trim()))) {
    return (
      <ol key={key} className="list-decimal list-outside ml-5 my-4 space-y-2 text-ink-soft">
        {lines.map((l, i) => (
          <li key={i} className="leading-relaxed">
            {renderInline(l.replace(/^\d+\.\s/, '').trim())}
          </li>
        ))}
      </ol>
    );
  }

  return (
    <p key={key} className="text-ink-soft leading-relaxed my-4">
      {renderInline(block)}
    </p>
  );
}

function renderInline(text: string): React.ReactNode {
  const parts = text.split(/(\[[^\]]+\]\([^)]+\)|`[^`]+`|\*\*[^*]+\*\*)/g);
  return parts.map((part, i) => {
    const link = part.match(/^\[([^\]]+)\]\(([^)]+)\)$/);
    if (link) {
      return link[2].startsWith('http') ? (
        <a key={i} href={link[2]} target="_blank" rel="noopener noreferrer" className="prose-link">
          {link[1]}
        </a>
      ) : (
        <Link key={i} href={link[2]} className="prose-link">
          {link[1]}
        </Link>
      );
    }
    const code = part.match(/^`([^`]+)`$/);
    if (code) return <code key={i} className="[overflow-wrap:anywhere]">{code[1]}</code>;
    const strong = part.match(/^\*\*([^*]+)\*\*$/);
    if (strong) return <strong key={i} className="text-ink">{renderInline(strong[1])}</strong>;
    return <React.Fragment key={i}>{part}</React.Fragment>;
  });
}
