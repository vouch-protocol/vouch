'use client';

import React, { useState } from 'react';

import CoreStatus from './CoreStatus';
import { useCore, type Core } from './wasm';
import styles from './steps.module.css';

/** The pieces the step-by-step demos are made of. */

const ALLOW = '#3f7d55';
const DENY = 'rgb(var(--color-burgundy))';

/** One answer from the core: who asked, what for, and the words that came back. */
export type Row = { who?: string; what: string; ok: boolean; words?: string };

/** The section a demo lives in. Its steps run once the core has loaded. */
export function Lab({
  heading,
  note,
  needs,
  children,
}: {
  heading: string;
  note: string;
  /** The core calls the demo makes. */
  needs: (keyof Core)[];
  children: (core: Core | null, run: (f: () => void) => () => void) => React.ReactNode;
}) {
  const state = useCore(needs);
  const [error, setError] = useState('');
  const run = (f: () => void) => () => {
    setError('');
    try {
      f();
    } catch (e) {
      setError(e instanceof Error ? e.message : String(e));
    }
  };
  return (
    <section className="scroll-mt-24">
      <div className="container-wide py-16">
        <div className="section-heading">
          <span className="num">&sect; I</span>
          <h2>{heading}</h2>
        </div>
        <p className="eyebrow mb-6">{note}</p>
        <div className={styles.demo}>
          <CoreStatus {...state} />
          <ol className={styles.steps}>{children(state.core, run)}</ol>
          {error && (
            <div className={styles.error} role="alert">
              That step failed in your browser, so nothing was signed or checked for it.
              <br />
              <span className={styles.mono}>{error}</span>
            </div>
          )}
        </div>
      </div>
    </section>
  );
}

export function Step({
  n,
  title,
  done,
  children,
}: {
  n: number;
  title: string;
  done?: boolean;
  children: React.ReactNode;
}) {
  return (
    <li className={`${styles.step}${done ? ' ' + styles.stepDone : ''}`}>
      <div className={styles.stepHead}>
        <span className={styles.stepNum}>{n}</span>
        <h3 className={styles.stepTitle}>{title}</h3>
      </div>
      <div className={styles.stepBody}>{children}</div>
    </li>
  );
}

export function Button({
  onClick,
  disabled,
  quiet,
  children,
}: {
  onClick: () => void;
  disabled?: boolean;
  quiet?: boolean;
  children: React.ReactNode;
}) {
  return (
    <button type="button" className={quiet ? styles.ghost : styles.button} onClick={onClick} disabled={disabled}>
      {children}
    </button>
  );
}

export const Buttons = ({ children }: { children: React.ReactNode }) => <div className={styles.row}>{children}</div>;

export const Said = ({ children }: { children: React.ReactNode }) => <p className={styles.said}>{children}</p>;

export function Card({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <div className={styles.card}>
      <div className={styles.cardLabel}>{label}</div>
      <div className={`${styles.mono} ${styles.file}`}>{children}</div>
    </div>
  );
}

export function Verdicts({ rows, yes = 'ALLOWED', no = 'REFUSED' }: { rows: Row[]; yes?: string; no?: string }) {
  return (
    <div className={styles.checks} role="status" aria-live="polite">
      {rows.map((row, i) => {
        const color = row.ok ? ALLOW : DENY;
        return (
          <div key={i} className={styles.verdict}>
            {row.who && <span className={styles.caller}>{row.who}</span>}
            <span>{row.what}</span>
            <span className={styles.badge} style={{ color, borderColor: color }}>
              {row.ok ? `✓ ${yes}` : `✕ ${no}`}
            </span>
            {row.words && <span className={styles.reason}>{row.words}</span>}
          </div>
        );
      })}
    </div>
  );
}
