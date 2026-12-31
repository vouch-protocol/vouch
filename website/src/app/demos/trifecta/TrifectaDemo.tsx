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

export default function TrifectaDemo() {
  return (
    <Lab heading="Check the set, not the tool" note="One step · vouch trifecta" needs={['toolRules']}>
      {(core) => <Demo core={core} />}
    </Lab>
  );
}
