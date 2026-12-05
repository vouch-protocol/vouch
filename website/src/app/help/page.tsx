import type { Metadata } from 'next';
import Link from 'next/link';
import { HELP_SECTIONS } from './help-data';
import HelpClient from './HelpClient';

export const metadata: Metadata = {
    title: 'Help & Guides',
    description:
        'Step-by-step guides for Vouch Protocol: quickstarts in every language, identity and keys, permissions and the policy file, protecting your tools and APIs, running in production, revocation, records, and robots.',
};

export default function HelpPage() {
    const totalArticles = HELP_SECTIONS.reduce((sum, s) => sum + s.articles.length, 0);

    return (
        <>
            {/* Hero */}
            <section className="border-b border-rule">
                <div className="container-wide py-16 md:py-20">
                    <div className="eyebrow mb-5">Help &amp; Guides</div>
                    <h1 className="font-serif font-semibold text-ink leading-[1.1] tracking-tight mb-5 text-[clamp(2rem,4.2vw,3rem)]">
                        Step-by-step guides, from your first credential to production.
                    </h1>
                    <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose mb-5">
                        {HELP_SECTIONS.length} parts, {totalArticles} guides. Start with the quickstart for your language.
                        Then open the part you need: identity and keys, permissions, protecting your tools, running in
                        production, revocation, records, or robots. The list on the left jumps to any guide, and the
                        search box looks through all of them.
                    </p>
                    <p className="text-ink-soft text-[1.05rem] leading-relaxed max-w-prose">
                        New to Vouch Protocol? The six-step{' '}
                        <Link href="/onboard/" className="text-burgundy underline-offset-4 hover:underline">
                            onboarding wizard
                        </Link>{' '}
                        walks you to a working setup one step at a time. Looking for one setting, flag, route or
                        refusal? The{' '}
                        <Link href="/reference/" className="text-burgundy underline-offset-4 hover:underline">
                            developer reference
                        </Link>{' '}
                        lists every one, generated from the code.
                    </p>
                </div>
            </section>

            {/* Help content */}
            <section>
                <div className="container-wide py-12 md:py-16">
                    <HelpClient sections={HELP_SECTIONS} />
                </div>
            </section>
        </>
    );
}
