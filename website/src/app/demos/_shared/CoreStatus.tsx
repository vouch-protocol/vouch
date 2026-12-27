import React from 'react';

import styles from './demo.module.css';
import type { CoreState } from './wasm';

/** What a demo shows while the core loads, or when it cannot run. */
export default function CoreStatus({ core, error }: CoreState) {
  if (error) {
    return (
      <div className={styles.error}>
        This demo could not start, so nothing was signed or checked. Nothing here is faked.
        <br />
        {error}
      </div>
    );
  }
  return core ? null : <div className={styles.mono}>Loading the WebAssembly core…</div>;
}
