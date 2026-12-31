'use client';

import React, { useState } from 'react';

import { Button, Buttons, Card, Lab, Said, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, iso, newIdentity, short, signOne, type Core, type Identity, type Json } from '../_shared/wasm';

/**
 * Two heartbeat openings that name the same predecessor, checked by
 * `verifyEquivocationProof`.
 */

function checkIn(core: Core, agent: Identity, session: string, after: string): Json {
  const now = iso(new Date());
  const beat = {
    version: '1.0',
    type: 'heartbeat_request',
    subject_did: agent.did_key,
    session_id: session,
    interval_index: 0,
    issued_at: now,
    actionMerkleRoot: 'uEmpty',
    canaryCommitment: core.canaryCommitment(core.canarySecret()),
    behavioralDigest: { apiCalls: 3 },
    predecessor: { session: after },
  };
  return JSON.parse(signOne(core, beat, agent, now));
}

const WORDS: Record<string, string> = {
  equivocation_proven: 'two runs both say they follow run 1, so the key is in two places',
  proof_same_session: 'one run repeating itself proves nothing',
  proof_predecessors_differ: 'these runs follow different runs, as an honest agent’s do',
  proof_signature_invalid: 'a check-in was changed, so it is not the agent’s',
};

function judge(core: Core, agent: Identity, what: string, heartbeats: Json[]): Row {
  const proof = { type: 'VouchHeartbeatEquivocation', agent: agent.did_key, heartbeats };
  const got = JSON.parse(core.verifyEquivocationProof(JSON.stringify(proof), agent.did_key));
  return { what, ok: got.valid, words: WORDS[got.reason] ?? got.reason };
}

type World = { agent: Identity; honest: Json; next?: Json; copy?: Json };

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [rows, setRows] = useState<Row[]>([]);

  const add = (what: string, beats: (w: World) => Json[]) =>
    run(() => {
      if (core && world) setRows([...rows, judge(core, world.agent, what, beats(world))]);
    });

  return (
    <>
      <Step n={1} title="Your agent checks in" done={!!world}>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core) return;
            const agent = newIdentity(core);
            setWorld({ agent, honest: checkIn(core, agent, 'run-2', 'run-1') });
            setRows([]);
          })}
        >
          {world ? 'Start again with a new key' : 'Start run 2'}
        </Button>
        {world && <Card label="Signed by the agent">{`${short(world.agent.did_key)}\n"I am run-2, and I follow run-1."`}</Card>}
      </Step>

      <Step n={2} title="Someone copies the key" done={!!world?.copy}>
        <Buttons>
          <Button
            disabled={!world || !!world.next}
            onClick={run(() => {
              if (core && world) setWorld({ ...world, next: checkIn(core, world.agent, 'run-3', 'run-2') });
            })}
          >
            The agent restarts normally
          </Button>
          <Button
            disabled={!world || !!world.copy}
            onClick={run(() => {
              if (core && world) setWorld({ ...world, copy: checkIn(core, world.agent, 'run-9', 'run-1') });
            })}
          >
            The copy checks in
          </Button>
        </Buttons>
        {world?.next && <Said>Run 3 says it follows run 2.</Said>}
        {world?.copy && <Said>The copy says it is run 9, and it too follows run 1. Its signature is perfectly good.</Said>}
      </Step>

      <Step n={3} title="Ask what the check-ins prove" done={rows.some((r) => r.ok)}>
        <Buttons>
          <Button disabled={!world?.next} onClick={add('run 2 and run 3', (w) => [w.honest, w.next])}>
            Compare run 2 and run 3
          </Button>
          <Button disabled={!world?.copy} onClick={add('run 2 and the copy', (w) => [w.honest, w.copy])}>
            Compare run 2 and the copy
          </Button>
          <Button
            quiet
            disabled={!world?.copy}
            onClick={add('run 2 and a doctored copy', (w) => [w.honest, { ...w.copy, session_id: 'run-7' }])}
          >
            Try to frame the agent
          </Button>
        </Buttons>
        {rows.length > 0 && <Verdicts rows={rows} yes="PROVEN" no="NO PROOF" />}
      </Step>
    </>
  );
}

export default function CopiedKeyDemo() {
  return (
    <Lab
      heading="Two runs, one past"
      note="Three steps · session chains"
      needs={[...KEY_CALLS, 'attachProof', 'canaryCommitment', 'canarySecret', 'verifyEquivocationProof']}
    >
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
