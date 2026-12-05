/**
 * Example: React components that sign with the Vouch Protocol sidecar.
 *
 * The signing key stays in the sidecar (`vouch sidecar --policy
 * vouch-policy.json`, listening on http://127.0.0.1:8877). The page talks to
 * it with the SDK's SidecarClient. A page served from a browser origin needs
 * that origin in the policy's network.allowedOrigins and the sidecar's token,
 * which the sidecar prints when it starts.
 */

import React, { useState, useCallback } from 'react';
import { SidecarClient, SidecarError } from '@vouch-protocol-official/sdk';
import type { ContentSignature } from '@vouch-protocol-official/sdk';

// ============================================================================
// The client
// ============================================================================

/** One client for the page. Pass the token the sidecar printed at start. */
function makeClient(token?: string): SidecarClient {
    return new SidecarClient({ url: 'http://127.0.0.1:8877', token });
}

/** A refusal or failure in plain words, and a short kind for styling. */
function describe(error: unknown): { message: string; errorType: string } {
    if (error instanceof SidecarError) {
        if (error.status === 0) {
            return {
                message: 'The Vouch Protocol sidecar is not running. Start it with: vouch sidecar --policy vouch-policy.json',
                errorType: 'connection',
            };
        }
        if (error.status === 401) {
            return { message: 'The sidecar needs its token. Paste the token it printed when it started.', errorType: 'token' };
        }
        if (error.status === 403) {
            return { message: `The sidecar refused: ${error.reason}`, errorType: 'refused' };
        }
        return { message: error.message, errorType: 'sidecar' };
    }
    return { message: (error as Error).message, errorType: 'unknown' };
}

// ============================================================================
// Custom Hook: useVouchSign
// ============================================================================

type SigningState =
    | { status: 'idle' }
    | { status: 'signing' }
    | { status: 'success'; result: ContentSignature }
    | { status: 'error'; message: string; errorType: string };

function useVouchSign(token?: string) {
    const [state, setState] = useState<SigningState>({ status: 'idle' });
    const [client] = useState(() => makeClient(token));

    const sign = useCallback(async (content: string) => {
        setState({ status: 'signing' });
        try {
            const result = await client.signContent(content);
            setState({ status: 'success', result });
            return result;
        } catch (error) {
            setState({ status: 'error', ...describe(error) });
            throw error;
        }
    }, [client]);

    const reset = useCallback(() => setState({ status: 'idle' }), []);

    return { state, sign, reset };
}

// ============================================================================
// Sign Text Component
// ============================================================================

interface SignTextProps {
    token?: string;
    onSigned?: (result: ContentSignature) => void;
}

function SignTextComponent({ token, onSigned }: SignTextProps) {
    const [content, setContent] = useState('');
    const { state, sign, reset } = useVouchSign(token);

    const handleSign = async () => {
        if (!content.trim()) return;
        try {
            onSigned?.(await sign(content));
        } catch {
            // The error is already in state.
        }
    };

    return (
        <div className="vouch-sign-text">
            <h3>Sign text</h3>
            <textarea
                value={content}
                onChange={(e) => setContent(e.target.value)}
                placeholder="Enter content to sign..."
                rows={4}
                disabled={state.status === 'signing'}
            />
            <div className="actions">
                <button onClick={handleSign} disabled={state.status === 'signing' || !content.trim()}>
                    {state.status === 'signing' ? 'Signing...' : 'Sign'}
                </button>
                {state.status !== 'idle' && <button onClick={reset}>Reset</button>}
            </div>
            {state.status === 'error' && <div className="error">{state.message}</div>}
            {state.status === 'success' && (
                <div className="success">
                    <p>Signed.</p>
                    <p><strong>Signature:</strong> {state.result.signature.slice(0, 24)}...</p>
                    <p><strong>Time:</strong> {state.result.timestamp}</p>
                    <p><strong>DID:</strong> {state.result.did}</p>
                </div>
            )}
        </div>
    );
}

// ============================================================================
// Sign File Component
// ============================================================================

async function sha256Hex(file: File): Promise<string> {
    const digest = await crypto.subtle.digest('SHA-256', await file.arrayBuffer());
    return Array.from(new Uint8Array(digest), (b) => b.toString(16).padStart(2, '0')).join('');
}

interface SignFileProps {
    token?: string;
    onSigned?: (signature: ContentSignature) => void;
}

/** Signs a file's SHA-256 digest and downloads the signature beside it. */
function SignFileComponent({ token, onSigned }: SignFileProps) {
    const [file, setFile] = useState<File | null>(null);
    const [status, setStatus] = useState<'idle' | 'signing' | 'success' | 'error'>('idle');
    const [error, setError] = useState('');

    const handleFileChange = (e: React.ChangeEvent<HTMLInputElement>) => {
        setFile(e.target.files?.[0] || null);
        setStatus('idle');
        setError('');
    };

    const handleSign = async () => {
        if (!file) return;
        setStatus('signing');
        try {
            const signature = await makeClient(token).signContent(`sha256:${await sha256Hex(file)}`);
            setStatus('success');
            onSigned?.(signature);
            const blob = new Blob([JSON.stringify(signature, null, 2)], { type: 'application/json' });
            const url = URL.createObjectURL(blob);
            const a = document.createElement('a');
            a.href = url;
            a.download = `${file.name}.vouch-signature.json`;
            a.click();
            URL.revokeObjectURL(url);
        } catch (err) {
            setStatus('error');
            setError(describe(err).message);
        }
    };

    return (
        <div className="vouch-sign-file">
            <h3>Sign a file</h3>
            <input type="file" onChange={handleFileChange} disabled={status === 'signing'} />
            {file && <p>{file.name} ({(file.size / 1024).toFixed(1)} KB)</p>}
            <button onClick={handleSign} disabled={!file || status === 'signing'}>
                {status === 'signing' ? 'Signing...' : 'Sign file'}
            </button>
            {status === 'error' && <div className="error">{error}</div>}
            {status === 'success' && <div className="success">Signed. The signature file was downloaded.</div>}
        </div>
    );
}

// ============================================================================
// Sidecar Status Component
// ============================================================================

function VouchStatusComponent({ token }: { token?: string }) {
    const [status, setStatus] = useState<'unknown' | 'online' | 'offline'>('unknown');
    const [did, setDid] = useState<string | null>(null);

    const checkStatus = useCallback(async () => {
        const client = makeClient(token);
        try {
            await client.health();
            setStatus('online');
            try {
                setDid((await client.did()).did);
            } catch {
                setDid(null);
            }
        } catch {
            setStatus('offline');
            setDid(null);
        }
    }, [token]);

    React.useEffect(() => {
        checkStatus();
        const interval = setInterval(checkStatus, 30000);
        return () => clearInterval(interval);
    }, [checkStatus]);

    return (
        <div className="vouch-status">
            <h3>Vouch Protocol sidecar</h3>
            <p>
                <strong>Sidecar:</strong>{' '}
                {status === 'unknown' && 'checking...'}
                {status === 'online' && 'running'}
                {status === 'offline' && 'not running'}
            </p>
            {did && <p><strong>DID:</strong> {did}</p>}
            {status === 'offline' && (
                <p className="hint">Start it with <code>vouch sidecar --policy vouch-policy.json</code></p>
            )}
            <button onClick={checkStatus}>Refresh</button>
        </div>
    );
}

// ============================================================================
// Main App Component
// ============================================================================

function VouchApp({ token }: { token?: string }) {
    return (
        <div className="vouch-app">
            <h1>Vouch Protocol in React</h1>
            <VouchStatusComponent token={token} />
            <hr />
            <SignTextComponent token={token} onSigned={(r) => console.log('Signed:', r)} />
            <hr />
            <SignFileComponent token={token} onSigned={(s) => console.log('Signed file digest:', s.content_hash)} />
        </div>
    );
}

export {
    VouchApp,
    VouchStatusComponent,
    SignTextComponent,
    SignFileComponent,
    useVouchSign,
};
