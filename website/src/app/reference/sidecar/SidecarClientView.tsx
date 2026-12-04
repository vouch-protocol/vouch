'use client';

import React, { useMemo } from 'react';
import Link from 'next/link';
import CodeBlock from '@/components/CodeBlock';
import RefShell, { matches, useInitialQuery } from '../_components/RefShell';
import { Facts, Inline, slug } from '../_components/RefParts';
import type { SidecarData, SidecarRoute } from '../_components/types';

function typeOf(t: string | string[] | undefined): string {
    if (Array.isArray(t)) return t.join(' or ');
    return t ?? 'object or list';
}

function Route({ route }: { route: SidecarRoute }) {
    const fields = route.request?.properties ? Object.entries(route.request.properties) : [];
    const required = new Set(route.request?.required ?? []);
    return (
        <article id={`route-${slug(route.path) || 'root'}`} className="mt-14 first:mt-0 scroll-mt-24">
            <h3 className="font-mono text-[1.15rem] text-ink">
                <span className="text-burgundy font-semibold mr-3">{route.method}</span>
                {route.path}
            </h3>
            <p className="font-serif italic text-ink-soft mt-1 mb-3">{route.summary}</p>
            <p className="text-ink-soft leading-relaxed mb-3 max-w-prose-wide">
                <Inline text={route.description} />
            </p>
            <Facts
                rows={[
                    ['Token', route.auth ? 'Authorization: Bearer <token>, when the sidecar has one (VOUCH_SIDECAR_TOKEN)' : 'not needed'],
                    ['Body', fields.length ? 'application/json' : 'none'],
                ]}
            />
            {fields.length > 0 && (
                <div className="my-4 overflow-x-auto">
                    <table className="w-full text-[0.9rem]">
                        <thead>
                            <tr className="border-b-2 border-ink">
                                <th className="text-left py-2 pr-4 font-serif font-semibold">Field</th>
                                <th className="text-left py-2 pr-4 font-serif font-semibold">Type</th>
                                <th className="text-left py-2 font-serif font-semibold">What it is</th>
                            </tr>
                        </thead>
                        <tbody>
                            {fields.map(([name, f]) => (
                                <tr key={name} className="border-b border-rule-light align-top">
                                    <td className="py-2 pr-4 whitespace-nowrap">
                                        <code>{name}</code>
                                        {required.has(name) && <span className="block text-[0.7rem] font-mono uppercase text-burgundy">required</span>}
                                    </td>
                                    <td className="py-2 pr-4 text-ink-soft whitespace-nowrap">{typeOf(f.type)}</td>
                                    <td className="py-2 text-ink-soft">
                                        <Inline text={f.description ?? ''} />
                                    </td>
                                </tr>
                            ))}
                        </tbody>
                    </table>
                </div>
            )}
            <div className="eyebrow-faint mt-5 mb-2">Answers</div>
            <ul className="list-none space-y-1 text-[0.92rem]">
                {route.responses.map((r) => (
                    <li key={r.status} className="text-ink-soft">
                        <code className={r.status === '200' ? 'text-ink' : 'text-burgundy'}>{r.status}</code>{' '}
                        <Inline text={r.description} />
                    </li>
                ))}
            </ul>
            <div className="eyebrow-faint mt-6 mb-1">Try it</div>
            {route.examples.map((e) => (
                <div key={e.name}>
                    <p className="text-ink-soft text-[0.92rem] mt-3 -mb-2">
                        {e.name} <span className="text-ink-faint">(answers {e.status})</span>
                    </p>
                    <CodeBlock code={e.curl} language="bash" />
                </div>
            ))}
        </article>
    );
}

export default function SidecarClientView({ data }: { data: SidecarData }) {
    const [query, setQuery] = useInitialQuery();
    const routes = useMemo(
        () => data.routes.filter((r) => matches(query, r.path, r.method, r.summary, r.description, r.request, r.responses)),
        [data.routes, query],
    );
    const nav = [
        { id: 'routes', title: 'Routes', items: routes.map((r) => ({ id: `route-${slug(r.path) || 'root'}`, title: r.path })) },
        { id: 'refusals', title: 'Refused before a route', items: [] },
    ];
    return (
        <RefShell label="routes" nav={nav} query={query} onQuery={setQuery} shown={routes.length} total={data.routes.length}>
            <section id="routes" className="mb-16 scroll-mt-24">
                <h2 className="font-serif font-semibold text-[1.7rem] tracking-tight mb-2 pb-3 border-b-2 border-ink">Routes</h2>
                <p className="text-ink-soft leading-relaxed mb-8 max-w-prose">
                    Errors come back as plain text with the status code: the text is the reason. The flags the sidecar
                    starts with are on the <Link className="prose-link" href="/reference/cli/#cmd-sidecar">command-line page</Link>,
                    and what it may sign comes from the <Link className="prose-link" href="/reference/policy/#section-signing">policy file</Link>.
                </p>
                {routes.map((r) => (
                    <Route key={r.path} route={r} />
                ))}
            </section>
            {!query && (
                <section id="refusals" className="mb-16 scroll-mt-24">
                    <h2 className="font-serif font-semibold text-[1.7rem] tracking-tight mb-2 pb-3 border-b-2 border-ink">
                        Refused before a route
                    </h2>
                    <p className="text-ink-soft leading-relaxed mb-6 max-w-prose">
                        Every request passes these checks first, whatever its path.
                    </p>
                    <ul className="list-none space-y-1.5 text-[0.92rem]">
                        {data.commonRefusals.map((r) => (
                            <li key={r.message} className="text-ink-soft">
                                <code className="text-burgundy">{r.status}</code> <code>{r.message}</code>
                            </li>
                        ))}
                    </ul>
                </section>
            )}
        </RefShell>
    );
}
