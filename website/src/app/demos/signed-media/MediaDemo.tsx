'use client';

import React, { useEffect, useRef, useState } from 'react';

import { Button, Buttons, Card, Lab, Said, Step, Verdicts, type Row } from '../_shared/Steps';
import styles from '../_shared/steps.module.css';
import { KEY_CALLS, ask, iso, newIdentity, short, type Core, type Identity } from '../_shared/wasm';

/**
 * A media record as `recordSign` makes it over the file's digest, checked with
 * `recordStep`, which asks for the digest of the file as it is now.
 */

const SIZE = 16;

/** The bytes of the picture as a PNG file. */
function fileOf(canvas: HTMLCanvasElement): Uint8Array {
  const b64 = canvas.toDataURL('image/png').split(',')[1];
  return Uint8Array.from(atob(b64), (c) => c.charCodeAt(0));
}

const digestOf = (core: Core, file: Uint8Array): string =>
  JSON.parse(core.mediaBytes(JSON.stringify({ fn: 'fileDigest' }), file)).digest;

function paint(canvas: HTMLCanvasElement) {
  const g = canvas.getContext('2d')!;
  g.fillStyle = '#bcd4e6';
  g.fillRect(0, 0, SIZE, SIZE);
  g.fillStyle = '#e8b04b';
  g.fillRect(11, 2, 3, 3);
  g.fillStyle = '#6a8f4f';
  g.fillRect(0, 11, SIZE, 5);
  g.fillStyle = '#8b3a3a';
  g.fillRect(3, 8, 5, 5);
}

type Signed = { signer: Identity; record: string };

function check(core: Core, record: string, file: Uint8Array, signer: Identity): Row {
  const request = { fn: 'recordStep', record, mldsaPublicKey: signer.mldsa.multikey, canFetch: false, now: iso(new Date()) };
  let step = ask(core, 'mediaRules', request);
  if (step.next === 'need') {
    step = ask(core, 'mediaRules', { ...request, answers: { digests: { [step.digest]: digestOf(core, file) } } });
  }
  return {
    what: 'the picture',
    ok: step.valid,
    words: step.valid ? `signed by ${step.claimed.displayName}, ${short(step.did)}` : step.reason,
  };
}

function Demo({ core, run }: { core: Core | null; run: (f: () => void) => () => void }) {
  const canvas = useRef<HTMLCanvasElement>(null);
  const [signed, setSigned] = useState<Signed | null>(null);
  const [rows, setRows] = useState<Row[]>([]);

  useEffect(() => {
    if (canvas.current) paint(canvas.current);
  }, []);

  const dot = (x: number, y: number) => {
    const g = canvas.current?.getContext('2d');
    if (!g) return;
    g.fillStyle = '#1f1f1f';
    g.fillRect(x, y, 1, 1);
  };
  const click = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const box = e.currentTarget.getBoundingClientRect();
    dot(Math.floor(((e.clientX - box.left) / box.width) * SIZE), Math.floor(((e.clientY - box.top) / box.height) * SIZE));
  };

  return (
    <>
      <Step n={1} title="Here is your picture">
        <canvas ref={canvas} width={SIZE} height={SIZE} className={styles.canvas} onClick={click} aria-label="A small picture of a house under the sun" />
        <Said>Click the picture to paint a dot on it.</Said>
      </Step>

      <Step n={2} title="Sign it" done={!!signed}>
        <Button
          disabled={!core}
          onClick={run(() => {
            if (!core || !canvas.current) return;
            paint(canvas.current); // a fresh picture, so an earlier dot never counts as the original
            const signer = newIdentity(core);
            const { record } = ask(core, 'mediaRules', {
              fn: 'recordSign',
              seedB64: signer.seed_b64,
              mldsaSecretKey: signer.mldsa.secret_b64,
              mldsaPublicKey: signer.mldsa.public_b64,
              did: signer.did_key,
              displayName: 'Asha',
              claim: 'signed',
              fileDigest: digestOf(core, fileOf(canvas.current)),
              now: iso(new Date()),
            });
            setSigned({ signer, record });
            setRows([]);
          })}
        >
          Sign as Asha
        </Button>
        {signed && (
          <Card label="The signed record (start of it)">{`${signed.record.slice(0, 220)}…`}</Card>
        )}
      </Step>

      <Step n={3} title="Check it, then try to change it" done={rows.some((r) => !r.ok)}>
        <Buttons>
          <Button
            disabled={!signed}
            onClick={run(() => {
              if (core && signed && canvas.current) setRows([...rows, check(core, signed.record, fileOf(canvas.current), signed.signer)]);
            })}
          >
            Check the picture
          </Button>
          <Button
            quiet
            disabled={!signed}
            onClick={run(() => {
              if (!core || !signed || !canvas.current) return;
              dot(1 + rows.length, 1);
              setRows([...rows, check(core, signed.record, fileOf(canvas.current), signed.signer)]);
            })}
          >
            Paint a dot, then check
          </Button>
          <Button
            quiet
            disabled={!signed}
            onClick={run(() => {
              if (!core || !signed || !canvas.current) return;
              const forged = signed.record.replace('"Asha"', '"Mallory"');
              setRows([...rows, { ...check(core, forged, fileOf(canvas.current), signed.signer), what: 'the record, renamed to Mallory' }]);
            })}
          >
            Change the name in the record
          </Button>
        </Buttons>
        {rows.length > 0 && <Verdicts rows={rows} yes="VERIFIED" no="NOT VERIFIED" />}
      </Step>
    </>
  );
}

export default function MediaDemo() {
  return (
    <Lab heading="A signature that stays with the file" note="Three steps · signed media" needs={[...KEY_CALLS, 'mediaRules', 'mediaBytes']}>
      {(core, run) => <Demo core={core} run={run} />}
    </Lab>
  );
}
