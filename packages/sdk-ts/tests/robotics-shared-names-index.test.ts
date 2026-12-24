// The robotics names every Vouch Protocol SDK shares are reachable from the
// package root, and each points at the function in its own module.
import { describe, expect, it } from 'vitest';
import * as sdk from '../src/index';
import * as capability from '../src/robotics/capability';
import * as dtn from '../src/robotics/dtn';
import * as lifecycle from '../src/robotics/lifecycle';
import * as pq from '../src/robotics/pq';
import * as revocation from '../src/robotics/revocation';
import * as rootIdentity from '../src/robotics/root-identity';

describe('the shared robotics names at the package root', () => {
  it.each([
    ['checkSignedPhysicalAction', capability.checkSignedPhysicalAction],
    ['SCOPE_NOT_VERIFIED', capability.SCOPE_NOT_VERIFIED],
    ['checkRobotCredentialStatus', revocation.checkRobotCredentialStatus],
    ['buildOwnershipHead', lifecycle.buildOwnershipHead],
    ['verifyOwnershipChain', lifecycle.verifyOwnershipChain],
    ['signRobotPostQuantum', pq.signRobotPostQuantum],
    ['verifyRobotPostQuantum', pq.verifyRobotPostQuantum],
    ['isPostQuantum', pq.isPostQuantum],
    ['migrateToPostQuantum', pq.migrateToPostQuantum],
    ['buildRobotIdentityCredential', rootIdentity.buildRobotIdentityCredential],
    ['buildBundleCustodyTransfer', dtn.buildBundleCustodyTransfer],
    ['verifyBundleCustodyTransfer', dtn.verifyBundleCustodyTransfer],
    ['bundleCustodyChainOk', dtn.bundleCustodyChainOk],
  ])('%s', (name, value) => {
    expect(value).toBeDefined();
    expect((sdk as Record<string, unknown>)[name]).toBe(value);
  });

  it('keeps the earlier names', () => {
    expect(sdk.checkPhysicalAction).toBe(capability.checkPhysicalAction);
    expect(sdk.checkCredentialStatus).toBe(revocation.checkCredentialStatus);
    expect(sdk.buildCustodyHead).toBe(sdk.buildOwnershipHead);
    expect(sdk.verifyCustodyChain).toBe(sdk.verifyOwnershipChain);
    expect(sdk.signPq).toBe(sdk.signRobotPostQuantum);
    expect(sdk.buildRobotIdentity).toBe(sdk.buildRobotIdentityCredential);
  });
});
