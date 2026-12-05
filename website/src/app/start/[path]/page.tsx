import type { Metadata } from 'next';
import Link from 'next/link';
import { notFound } from 'next/navigation';
import CodeBlock from '@/components/CodeBlock';
import { PATHS, getPath, type VisitorPathData } from '../paths-data';

export const dynamicParams = false;

export function generateStaticParams() {
  return PATHS.map((p) => ({ path: p.id }));
}

export function generateMetadata({ params }: { params: { path: string } }): Metadata {
  const path = getPath(params.path);
  if (!path) return {};
  return { title: `${path.choice}`, description: path.intro };
}

function Video({ video }: { video: NonNullable<VisitorPathData['video']> }) {
  const isFile = /\.(mp4|webm)(\?|$)/i.test(video.url);
  return (
    <section className="border-b border-rule">
      <div className="container-wide py-14">
        <div className="eyebrow mb-4">Watch</div>
        <div className="aspect-video max-w-[880px] border border-rule bg-parchment-warm">
          {isFile ? (
            <video src={video.url} controls preload="metadata" className="w-full h-full" title={video.title} />
          ) : (
            <iframe
              src={video.url}
              title={video.title}
              className="w-full h-full"
              allow="encrypted-media; picture-in-picture; fullscreen"
              allowFullScreen
              loading="lazy"
            />
          )}
        </div>
      </div>
    </section>
  );
}

export default function PathPage({ params }: { params: { path: string } }) {
  const path = getPath(params.path);
  if (!path) notFound();

  return (
    <>
      <section className="border-b border-rule">
        <div className="container-wide py-16 md:py-20">
          <div className="eyebrow mb-5">
            <Link href="/start/" className="no-underline hover:underline">Start</Link> · {path.short}
          </div>
          <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
            {path.heading}
          </h1>
          <p className="text-ink-soft text-[1.1rem] leading-relaxed max-w-prose">{path.intro}</p>
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-14">
          <ol className="list-none space-y-12 max-w-[880px]">
            {path.steps.map((step, i) => (
              <li key={step.title} className="grid grid-cols-[2.5rem_1fr] md:grid-cols-[3.5rem_1fr] gap-x-4">
                <span className="font-serif font-semibold text-burgundy text-[2rem] md:text-[2.4rem] leading-none" aria-hidden="true">
                  {i + 1}
                </span>
                <div className="min-w-0">
                  <h2 className="font-serif font-semibold text-ink text-[1.35rem] tracking-tight mb-2">{step.title}</h2>
                  <p className="text-ink-soft leading-relaxed max-w-prose">{step.body}</p>
                  {step.command && <CodeBlock code={step.command} language="bash" className="text-[0.82rem] !pt-8" />}
                </div>
              </li>
            ))}
          </ol>
        </div>
      </section>

      <section className="border-b border-rule">
        <div className="container-wide py-14">
          <div className="border-l-2 border-burgundy bg-burgundy/[0.03] px-6 py-6 max-w-[880px] flex flex-col md:flex-row md:items-center md:justify-between gap-5">
            <div>
              <div className="eyebrow mb-2">Try it live</div>
              <p className="text-ink-soft leading-relaxed">{path.tryLive.note}</p>
            </div>
            <Link href={path.tryLive.href} className="btn-primary shrink-0 justify-center">
              {path.tryLive.label}
            </Link>
          </div>
        </div>
      </section>

      {path.video && <Video video={path.video} />}

      <section>
        <div className="container-wide py-14">
          <div className="eyebrow mb-5">Go deeper</div>
          <ul className="list-none grid sm:grid-cols-2 lg:grid-cols-3 gap-x-8 gap-y-3 max-w-[880px]">
            {path.deeper.map((link) => (
              <li key={link.href + link.label}>
                <Link
                  href={link.href}
                  className="text-ink-soft hover:text-burgundy no-underline border-b border-rule hover:border-burgundy transition-colors"
                >
                  {link.label} &rarr;
                </Link>
              </li>
            ))}
          </ul>
          <p className="mt-10 font-mono uppercase text-[0.7rem] tracking-[0.14em] text-ink-faint">
            Not quite you?{' '}
            <Link href="/start/" className="text-burgundy no-underline border-b border-burgundy">
              Pick another path
            </Link>
          </p>
        </div>
      </section>
    </>
  );
}
