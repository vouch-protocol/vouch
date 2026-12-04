/**
 * Example: Error handling patterns
 *
 * Two kinds of error matter here:
 *
 * - SidecarError: the sidecar refused a request (status is its HTTP status),
 *   or could not be reached (status 0). The reason says why.
 * - Refused: a guard refused a call on the receiving side. Its decision holds
 *   one of the fixed reasons.
 */

import {
    Guard,
    Refused,
    SidecarClient,
    SidecarError,
    policyFromObject,
    requireGuard,
} from '@vouch-protocol-official/sdk';

const INTENT = {
    action: 'read_database',
    target: 'users_table',
    resource: 'https://api.example.org/v1/users',
};

// ============================================================================
// Pattern 1: Tell the cases apart by status
// ============================================================================

async function specificErrorHandling() {
    const sidecar = new SidecarClient();

    try {
        const credential = await sidecar.sign(INTENT);
        console.log('Signed for:', String(credential.issuer));
    } catch (error) {
        if (!(error instanceof SidecarError)) throw error;

        if (error.status === 0) {
            console.log('Cannot reach the sidecar:', error.reason);
            console.log('   Start it with: vouch sidecar --policy vouch-policy.json');
        } else if (error.status === 401) {
            console.log('The sidecar wants a token. Set VOUCH_SIDECAR_TOKEN or pass { token }.');
        } else {
            // 403 and similar: the sidecar's policy or the person said no
            console.log(`Refused (${error.status}):`, error.reason);
        }
    }
}

// ============================================================================
// Pattern 2: Retry with backoff, only when the sidecar was unreachable
// ============================================================================

async function retryWithBackoff<T>(fn: () => Promise<T>, maxRetries = 3, baseDelay = 1000): Promise<T> {
    for (let attempt = 1; ; attempt++) {
        try {
            return await fn();
        } catch (error) {
            const unreachable = error instanceof SidecarError && error.status === 0;
            if (!unreachable || attempt >= maxRetries) throw error;

            const delay = baseDelay * Math.pow(2, attempt - 1);
            console.log(`Attempt ${attempt} failed, retrying in ${delay}ms...`);
            await new Promise((resolve) => setTimeout(resolve, delay));
        }
    }
}

async function retryExample() {
    const sidecar = new SidecarClient();
    // A refusal (401, 403) is an answer, so it is not retried.
    return retryWithBackoff(() => sidecar.sign(INTENT));
}

// ============================================================================
// Pattern 3: Fall back to unsigned
// ============================================================================

interface MaybeSigned {
    credential: Record<string, unknown> | null;
    signed: boolean;
    reason?: string;
}

async function signWithFallback(): Promise<MaybeSigned> {
    const sidecar = new SidecarClient();

    try {
        return { credential: await sidecar.sign(INTENT), signed: true };
    } catch (error) {
        if (error instanceof SidecarError) {
            const reason = error.status === 0 ? 'sidecar_offline' : `refused_${error.status}`;
            console.log(`Proceeding without a signature (${reason})`);
            return { credential: null, signed: false, reason };
        }
        throw error;
    }
}

// ============================================================================
// Pattern 4: A result type instead of exceptions
// ============================================================================

type SignResult =
    | { success: true; credential: Record<string, unknown> }
    | { success: false; error: string; status: number };

async function signSafe(): Promise<SignResult> {
    const sidecar = new SidecarClient();

    try {
        return { success: true, credential: await sidecar.sign(INTENT) };
    } catch (error) {
        return {
            success: false,
            error: error instanceof Error ? error.message : String(error),
            status: error instanceof SidecarError ? error.status : -1,
        };
    }
}

// ============================================================================
// Pattern 5: Several requests at once
// ============================================================================

async function batchSignWithErrors(resources: string[]) {
    const sidecar = new SidecarClient();

    const results = await Promise.allSettled(
        resources.map((resource) => sidecar.sign({ ...INTENT, resource })),
    );

    const succeeded = results.filter((r) => r.status === 'fulfilled');
    console.log(`Signed: ${succeeded.length}/${results.length}`);
    return results;
}

// ============================================================================
// Pattern 6: A refusal on the receiving side
// ============================================================================

async function guardRefusal(credential: unknown) {
    const guard = new Guard(
        policyFromObject({
            version: 1,
            target: 'users_table',
            trust: { issuers: ['did:key:z6Mk...'] },
            rules: [{ did: 'did:key:z6Mk...', allow: [{ action: 'read_database', resource: '**' }] }],
        }),
    );

    const readUsers = requireGuard(
        guard,
        async function read_database(args: { limit: number }) {
            return `read ${args.limit} users`;
        },
        { action: 'read_database' },
    );

    try {
        return await readUsers({ limit: 10, credential });
    } catch (error) {
        if (error instanceof Refused) {
            // The reason is one of the guard's fixed strings, such as "no credential"
            console.log('Refused:', error.decision.reason);
            return null;
        }
        throw error;
    }
}

async function main() {
    console.log('\nExample 1: Tell the cases apart');
    await specificErrorHandling();

    console.log('\nExample 2: Fall back to unsigned');
    const result = await signWithFallback();
    console.log(`   signed=${result.signed}`);

    console.log('\nExample 3: A result type');
    const safe = await signSafe();
    console.log(`   success=${safe.success}`);

    console.log('\nExample 4: A guard refuses a call with no credential');
    await guardRefusal(undefined);
}

export { batchSignWithErrors, retryExample };

main();
