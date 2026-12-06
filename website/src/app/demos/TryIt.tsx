import CodeBlock from '@/components/CodeBlock';
import { SNIPPETS } from './snippets';

/**
 * "Try it yourself": the tested example that does what the demo above does,
 * on your own machine. The code comes from examples/demos/ and runs in CI.
 */
export default function TryIt({ slug }: { slug: string }) {
  const snippet = SNIPPETS[slug];
  if (!snippet) return null;
  const isShell = snippet.language === 'bash';
  return (
    <section className="border-b border-rule">
      <div className="container-wide py-14">
        <div className="max-w-[880px]">
          <div className="eyebrow mb-3">Try it yourself</div>
          <h2 className="font-serif font-semibold text-ink tracking-tight text-[1.5rem] mb-3">
            The same thing, on your own machine.
          </h2>
          <p className="text-ink-soft leading-relaxed mb-5">
            {isShell ? (
              <>
                Install with <code className="font-mono text-[0.9em]">pip install vouch-protocol</code>, then run these
                commands in a terminal, one after another.
              </>
            ) : (
              <>
                Install with <code className="font-mono text-[0.9em]">pip install vouch-protocol</code>, save this as a
                file, and run it with Python.
              </>
            )}{' '}
            It&apos;s the same code as{' '}
            <a
              href={`https://github.com/vouch-protocol/vouch/blob/main/${snippet.file}`}
              className="prose-link"
            >
              {snippet.file}
            </a>
            , which runs on every change to the repo.
          </p>
          <CodeBlock code={snippet.code} language={snippet.language} />
        </div>
      </div>
    </section>
  );
}
