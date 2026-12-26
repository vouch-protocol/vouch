'use client';

import React, { useMemo } from 'react';
import CodeBlock from '@/components/CodeBlock';
import RefShell, { matches, useInitialQuery } from '../_components/RefShell';
import { Inline, NewBadge, slug } from '../_components/RefParts';
import type { CliCommand, CliData, CliOption } from '../_components/types';

function Options({ options }: { options: CliOption[] }) {
    if (options.length === 0) return <p className="text-ink-faint italic text-[0.92rem]">No flags.</p>;
    return (
        <div className="my-4 overflow-x-auto">
            <table className="w-full text-[0.9rem]">
                <thead>
                    <tr className="border-b-2 border-ink">
                        <th className="text-left py-2 pr-4 font-serif font-semibold">Flag</th>
                        <th className="text-left py-2 pr-4 font-serif font-semibold">What it does</th>
                        <th className="text-left py-2 font-serif font-semibold">Default</th>
                    </tr>
                </thead>
                <tbody>
                    {options.map((o) => (
                        <tr key={o.name} className="border-b border-rule-light align-top">
                            <td className="py-2 pr-4 whitespace-nowrap">
                                <code>{o.name}</code>
                                {o.newIn && (
                                    <span className="block">
                                        <NewBadge version={o.newIn} className="mt-1" />
                                    </span>
                                )}
                                {o.required && <span className="block text-[0.7rem] font-mono uppercase text-burgundy">required</span>}
                                {o.repeatable && <span className="block text-[0.7rem] font-mono uppercase text-ink-faint">repeatable</span>}
                            </td>
                            <td className="py-2 pr-4 text-ink-soft">
                                <Inline text={o.help} />
                                {o.useWhen && (
                                    <span className="block mt-1.5 text-ink-faint">
                                        <Inline text={o.useWhen} />
                                    </span>
                                )}
                                {o.choices && (
                                    <span className="block mt-1 text-ink-faint">
                                        One of: {o.choices.map((c, i) => (
                                            <React.Fragment key={c}>
                                                {i > 0 && ', '}
                                                <code>{c}</code>
                                            </React.Fragment>
                                        ))}
                                    </span>
                                )}
                            </td>
                            <td className="py-2">{o.default !== undefined ? <code>{String(o.default)}</code> : <span className="text-ink-faint">-</span>}</td>
                        </tr>
                    ))}
                </tbody>
            </table>
        </div>
    );
}

function Command({ command }: { command: CliCommand }) {
    return (
        <article id={`cmd-${slug(command.path)}`} className="mt-14 first:mt-0 scroll-mt-24">
            <h3 className="font-mono text-[1.15rem] font-semibold text-ink">
                vouch {command.path}
                <NewBadge version={command.newIn} />
            </h3>
            <p className="font-serif italic text-ink-soft mt-1 mb-3">
                <Inline text={command.summary} />
            </p>
            {command.description && command.description !== command.summary && (
                <p className="text-ink-soft leading-relaxed mb-3 max-w-prose-wide">
                    <Inline text={command.description} />
                </p>
            )}
            <CodeBlock code={command.usage} language="usage" />
            <Options options={command.options} />
            {command.examples.length > 0 && (
                <div className="mt-4">
                    <div className="eyebrow-faint mb-1">Examples</div>
                    {command.examples.map((e) => (
                        <div key={e.command}>
                            <p className="text-ink-soft text-[0.92rem] mt-3 -mb-2">{e.says}</p>
                            <CodeBlock code={e.command} language="bash" />
                        </div>
                    ))}
                </div>
            )}
        </article>
    );
}

export default function CliClient({ data }: { data: CliData }) {
    const [query, setQuery] = useInitialQuery();
    const all = useMemo(() => data.commands.filter((c) => !c.group), [data.commands]);
    const shown = useMemo(
        () => all.filter((c) => matches(query, c.path, c.summary, c.description, c.options, c.examples)),
        [all, query],
    );
    const groups = new Map<string, CliCommand[]>();
    for (const c of shown) {
        const head = c.path.split(' ')[0];
        groups.set(head, [...(groups.get(head) ?? []), c]);
    }
    const summaryOf = (head: string) => data.commands.find((c) => c.path === head)?.summary ?? '';
    const nav = [
        { id: 'global', title: 'vouch', items: [] },
        ...Array.from(groups.entries()).map(([head, cmds]) => ({
            id: `cmd-${slug(cmds[0].path)}`,
            title: head,
            items: cmds.length > 1 || cmds[0].path !== head ? cmds.map((c) => ({ id: `cmd-${slug(c.path)}`, title: c.path })) : [],
        })),
    ];
    return (
        <RefShell label="commands" nav={nav} query={query} onQuery={setQuery} shown={shown.length} total={all.length}>
            {!query && (
                <section id="global" className="mb-16 scroll-mt-24">
                    <h2 className="font-serif font-semibold text-[1.7rem] tracking-tight mb-2 pb-3 border-b-2 border-ink">vouch</h2>
                    <p className="text-ink-soft leading-relaxed mb-4 max-w-prose">
                        Run <code>vouch</code> with no command at a terminal for a short menu. These flags work before any command.
                    </p>
                    <CodeBlock code={data.usage} language="usage" />
                    <Options options={data.globalOptions} />
                </section>
            )}
            {Array.from(groups.entries()).map(([head, cmds]) => (
                <section key={head} className="mb-16">
                    {(cmds.length > 1 || cmds[0].path !== head) && (
                        <>
                            <h2 className="font-serif font-semibold text-[1.7rem] tracking-tight mb-2 pb-3 border-b-2 border-ink">
                                vouch {head}
                            </h2>
                            <p className="text-ink-soft leading-relaxed mb-8 max-w-prose">
                                <Inline text={summaryOf(head)} />
                            </p>
                        </>
                    )}
                    {cmds.map((c) => (
                        <Command key={c.path} command={c} />
                    ))}
                </section>
            ))}
        </RefShell>
    );
}
