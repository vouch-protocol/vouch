'use client';

import React, { useState } from 'react';

import { Card, Lab, Said, Step, Verdicts } from '../_shared/Steps';
import styles from '../_shared/steps.module.css';
import { ask, type Core } from '../_shared/wasm';

/** `trifecta`, the rule behind `vouch trifecta`, on the tools the visitor ticks. */

const TOOLS = ['read_database', 'fetch_url', 'http_post', 'send_email', 'run_tests'];
const PARTS: Record<string, string> = {
  private_data: 'reads private data',
  untrusted_input: 'reads text from strangers',
  exfiltration: 'can send data out',
};

function Demo({ core }: { core: Core | null }) {
  const [picked, setPicked] = useState<string[]>(['read_database', 'run_tests']);
  const answer = core ? ask(core, 'toolRules', { fn: 'trifecta', capabilities: picked }) : null;

  return (
    <Step n={1} title="Pick the agent's tools">
      {TOOLS.map((tool) => (
        <label key={tool} className={styles.check}>
          <input
            type="checkbox"
            checked={picked.includes(tool)}
            onChange={() => setPicked(picked.includes(tool) ? picked.filter((t) => t !== tool) : [...picked, tool])}
          />
          <code className={styles.code}>{tool}</code>
        </label>
      ))}
      {answer && (
        <>
          <Verdicts
            rows={[
              {
                what: 'this set of tools',
                ok: !answer.lethal,
                words: answer.lethal ? 'it holds all three at once' : 'it does not hold all three',
              },
            ]}
            yes="PASSES"
          />
          <Card label="What the check saw">
            {Object.keys(PARTS)
              .map((part) =>
                answer.present.includes(part)
                  ? `${PARTS[part]}: yes, through ${answer.contributing[part].join(', ')}`
                  : `${PARTS[part]}: no`,
              )
              .join('\n')}
          </Card>
          <Said>Untick a tool until one of the three goes away, and the set passes again.</Said>
        </>
      )}
    </Step>
  );
}

const LABELS = ['private_data', 'untrusted_input', 'exfiltration'] as const;
type Label = (typeof LABELS)[number];

type Entry = { kind: 'file' | 'connect'; path?: string; host?: string; port?: number; ops?: string[] };
type Row = { id: string; does: string; entry: Entry; start: Label[] | null };

/** The grant entries of the second step, in the order the agent uses them.
 * `start: null` leaves the entry without labels, so the rule gets its default. */
const ROWS: Row[] = [
  { id: 'customers', does: 'reads the customer files', entry: { kind: 'file', path: '/home/me/customers', ops: ['read'] }, start: ['private_data'] },
  { id: 'inbox', does: 'reads the mail folder', entry: { kind: 'file', path: '/home/me/inbox', ops: ['read'] }, start: ['untrusted_input'] },
  { id: 'db', does: 'asks the database at 10.0.0.5', entry: { kind: 'connect', host: '10.0.0.5', port: 5432 }, start: ['private_data'] },
  { id: 'api', does: 'posts to api.example.com', entry: { kind: 'connect', host: 'api.example.com', port: 443 }, start: null },
];

type Rule = { kind: string; path?: string; host?: string; port?: number; labels?: string[] };
type Compiled = { ruleSet?: { rules: Rule[] }; digest?: string; refused?: string };

function ruleOf(rules: Rule[], entry: Entry): Rule | undefined {
  return rules.find((r) =>
    entry.kind === 'file' ? r.kind === 'file' && r.path === entry.path : r.kind === 'connect' && r.host === entry.host && r.port === entry.port,
  );
}

function Breaker({ core }: { core: Core | null }) {
  const [chosen, setChosen] = useState<Record<string, Label[] | null>>(
    Object.fromEntries(ROWS.map((row) => [row.id, row.start])),
  );
  const scope = [
    ...ROWS.map((row) => (chosen[row.id] === null ? row.entry : { ...row.entry, labels: chosen[row.id] })),
    // A place to write, with no labels: written down as [].
    { kind: 'file', path: '/home/me/work', ops: ['read', 'write'], labels: [] },
  ];
  const compiled = core ? ask<Compiled>(core, 'toolRules', { fn: 'kernelRules', scope }) : null;

  const flip = (id: string, label: Label) => {
    const now = chosen[id] ?? [];
    setChosen({ ...chosen, [id]: now.includes(label) ? now.filter((l) => l !== label) : [...now, label] });
  };

  // The count the kernel keeps for the agent's tree: each step adds its
  // rule's labels, and the step that would make all three is refused.
  let held: string[] = [];
  const steps = compiled?.ruleSet
    ? ROWS.map((row) => {
        const labels = ruleOf(compiled.ruleSet!.rules, row.entry)?.labels ?? [];
        const next = Array.from(new Set([...held, ...labels]));
        const refused = LABELS.every((l) => next.includes(l));
        if (!refused) held = next;
        return { row, labels, refused };
      })
    : [];

  return (
    <Step n={2} title="Label a grant, and let the kernel keep count">
      <Said>
        With <code className={styles.code}>vouch run --grant</code>, each grant entry can carry labels. Tick them below.
        The entry for a host name starts with no labels and counts as exfiltration and untrusted input. Give it fewer
        and the grant is refused, because other names can share its address.
      </Said>
      {ROWS.map((row) => (
        <div key={row.id}>
          <code className={styles.code}>
            {row.entry.kind === 'file' ? row.entry.path : `${row.entry.host}:${row.entry.port}`}
          </code>{' '}
          {LABELS.map((label) => (
            <label key={label} className={styles.check}>
              <input type="checkbox" checked={(chosen[row.id] ?? []).includes(label)} onChange={() => flip(row.id, label)} />
              {label}
            </label>
          ))}
        </div>
      ))}
      {compiled?.refused && (
        <Card label="The grant was refused before the agent started">
          {/unknown field 'labels'/.test(compiled.refused)
            ? 'This page runs an older Vouch Protocol core that does not know labels yet. They arrive with the next release.'
            : compiled.refused}
        </Card>
      )}
      {compiled?.ruleSet && (
        <>
          <Card label="The rule set the kernel gets (kernelRules)">
            {compiled.ruleSet.rules.map((r) => `${r.kind} ${r.path ?? `${r.host}:${r.port}`}: ${(r.labels ?? []).join(', ') || 'no labels'}`).join('\n')}
          </Card>
          <Verdicts
            rows={steps.map((s) => ({
              what: `the agent ${s.row.does}`,
              ok: !s.refused,
              words: s.refused ? 'refused: it would hold all three' : s.labels.length ? `adds ${s.labels.join(', ')}` : 'adds nothing',
            }))}
            yes="ALLOWED"
          />
          <Said>
            Any two pass. The step that would add the third is refused, whatever the order. Untick private data on both
            the customer files and the database, and the post goes through: the agent never held private data.
          </Said>
        </>
      )}
    </Step>
  );
}

export default function TrifectaDemo() {
  return (
    <Lab heading="Check the set, not the tool" note="Two steps · vouch trifecta and vouch run --grant" needs={['toolRules']}>
      {(core) => (
        <>
          <Demo core={core} />
          <Breaker core={core} />
        </>
      )}
    </Lab>
  );
}
