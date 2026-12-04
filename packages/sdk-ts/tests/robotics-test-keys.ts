import type * as crypto from 'crypto';

import { keyFor } from '../src/robotics/verify';
import type { Keys } from '../src/robotics/verify';

/** Trust `key` for the DID the credential names as issuer: "the caller knows this issuer's key". */
export function kd(credential: unknown, key: crypto.KeyObject | Uint8Array): Keys {
  const issuer = (credential as { issuer?: unknown } | null)?.issuer;
  const did =
    typeof issuer === 'string'
      ? issuer
      : issuer && typeof issuer === 'object' && typeof (issuer as { id?: unknown }).id === 'string'
        ? ((issuer as { id: string }).id)
        : 'did:none';
  return keyFor(did, key);
}
