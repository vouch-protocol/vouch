'use client';

import React, { useState } from 'react';

import { Button, Buttons, Card, Lab, Said, Step, Verdicts, type Row } from '../_shared/Steps';
import { KEY_CALLS, iso, newIdentity, short, type Core, type Identity, type Json } from '../_shared/wasm';

/** `createDidWebvhLog` and `verifyDidWebvhLog`. */

type World = { key: Identity; did: string; log: string };

function checkHistory(core: Core, world: World, what: string, log: string): Row {
  const got = JSON.parse(core.verifyDidWebvhLog(JSON.stringify({ did: world.did, log, now: iso(new Date()), options: {} })));
  return got.error
    ? { what, ok: false, words: got.error.text }
    : { what, ok: true, words: `version ${got.versionNumber}, key ${short(got.document.verificationMethod[0].publicKeyMultibase)}` };
}

/** A note signed with a key, checked against the key the history names. */
function checkNote(core: Core, world: World, what: string, by: Identity): Row {
  const got = JSON.parse(core.verifyDidWebvhLog(JSON.stringify({ did: world.did, log: world.log, now: iso(new Date()), options: {} })));
  const named = got.document.verificationMethod[0];
  const key = JSON.parse(core.decodeMultikey(named.publicKeyMultibase));
  const signed = core.attachProof(
    JSON.stringify({ '@context': ['https://www.w3.org/ns/credentials/v2'], issuer: world.did, note: 'pay the invoice' }),
    by.seed_b64,
    named.id,
    iso(new Date()),
  );
  const ok = core.verifyProof(signed, key.raw_b64);
  return { what, ok, words: ok ? 'signed by the key the history names' : 'that is not the key the history names' };
}

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const [world, setWorld] = useState<World | null>(null);
  const [checks, setChecks] = useState<Row[]>([]);
  const [notes, setNotes] = useState<Row[]>([]);

  const look = (what: string, log: (c: Core, w: World) => string) =>
    run(() => {
      if (core && world) setChecks([...checks, checkHistory(core, world, what, log(core, world))]);
    });
  const note = (what: string, by: (c: Core, w: World) => Identity) =>
    run(() => {
      if (core && world) setNotes([...notes, checkNote(core, world, what, by(core, world))]);
    });

  return (
    <>
      <Step n={1} title="Create the identity" done={!!world}>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core) return;
            const key = newIdentity(core);
            const made = JSON.parse(
              core.createDidWebvhLog(JSON.stringify({ seed: key.seed_b64, domain: 'acme.example', now: iso(new Date()) })),
            );
            setWorld({ key, did: made.did, log: made.log });
            setChecks([]);
            setNotes([]);
          })}
        >
          {world ? 'Start again with a new key' : 'Create it'}
        </Button>
        {world && (
          <>
            <Card label="The name">{world.did}</Card>
            <Card label="Its history file, did.jsonl (start of it)">{`${world.log.slice(0, 260)}…`}</Card>
          </>
        )}
      </Step>

      <Step n={2} title="Check the history, then tamper with it" done={checks.some((r) => !r.ok)}>
        <Buttons>
          <Button disabled={!world} onClick={look('the history as published', (_c, w) => w.log)}>
            Check it
          </Button>
          <Button
            quiet
            disabled={!world}
            onClick={look('the history with another key', (c, w) => w.log.split(w.key.multikey).join(newIdentity(c).multikey))}
          >
            Swap in another key
          </Button>
          <Button
            quiet
            disabled={!world}
            onClick={look('the history moved to evil.example', (_c, w) => w.log.split('acme.example').join('evil.example'))}
          >
            Change the domain
          </Button>
        </Buttons>
        {checks.length > 0 && <Verdicts rows={checks} yes="VERIFIED" />}
      </Step>

      <Step n={3} title="Check a signature against it" done={notes.length > 0}>
        <Buttons>
          <Button disabled={!world} onClick={note('a note from the owner', (_c, w) => w.key)}>
            The owner signs a note
          </Button>
          <Button quiet disabled={!world} onClick={note('a note from a stranger', (c) => newIdentity(c))}>
            A stranger signs as this name
          </Button>
        </Buttons>
        {notes.length > 0 && <Verdicts rows={notes} yes="VERIFIED" />}
        <Said>The key is read from the checked history, never from the note itself.</Said>
      </Step>
    </>
  );
}

export default function HistoryDemo() {
  return (
    <Lab
      heading="The name and its history"
      note="Three steps · did:webvh"
      needs={[...KEY_CALLS, 'createDidWebvhLog', 'verifyDidWebvhLog', 'decodeMultikey', 'attachProof', 'verifyProof']}
    >
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
