/**
 * The order of a step-up prompt's work, apart from React so it can be tested: ready the session
 * first, then ask the browser for the security key, then send the signed challenge. A renewal that
 * fails therefore fails before the key is touched, and the signed challenge is never thrown away
 * for a renewal: the verification request renews (or retries renewing) itself before it sends
 * anything (createClient's step-up token rule).
 */

/** The request field for what a prompt authorizes: one target, or a list. */
export const stepUpTarget = (target?: string | string[]) => (Array.isArray(target) ? { targetIds: target } : { targetId: target });

/** Decodes base64url (no padding needed) to bytes. */
export function base64urlToBuffer(base64url: string): ArrayBuffer {
    const base64 = base64url.replace(/-/g, '+').replace(/_/g, '/');
    const pad = base64.length % 4 === 0 ? '' : '='.repeat(4 - (base64.length % 4));
    const binary = atob(base64 + pad);
    const bytes = new Uint8Array(binary.length);
    for (let i = 0; i < binary.length; i++) bytes[i] = binary.charCodeAt(i);
    return bytes.buffer;
}

/** Encodes bytes as base64url without padding. */
export function bufferToBase64url(buffer: ArrayBuffer): string {
    const bytes = new Uint8Array(buffer);
    let binary = '';
    for (let i = 0; i < bytes.byteLength; i++) binary += String.fromCharCode(bytes[i]);
    return btoa(binary).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

/** What {@link readyAndUseSecurityKey} needs from its host. */
export interface StepUpKeyRun {
    /** Readies the session (the client's `prepareStepUp`); omitted, nothing is readied. */
    prepare?: () => Promise<void>;
    /** Whether to ask for the security key once the session is ready; false only readies it. */
    useKey: boolean;
    /** The host app's authenticated POST. */
    apiPost: <T = any>(path: string, body?: object) => Promise<T>;
    /** Asks the browser for an assertion (`navigator.credentials.get`). */
    getCredential: (options: CredentialRequestOptions) => Promise<Credential | null>;
    /** The step-up operation and its target or targets. */
    operation: string;
    targetId?: string | string[];
    /** Aborts the browser's prompt; checked between the steps. */
    signal: AbortSignal;
    /** True once the prompt was settled another way (a code, cancel): the run stops. */
    settled: () => boolean;
    /** Told when the session is ready and the key is about to be asked for. */
    onReady?: () => void;
}

/**
 * Readies the session, then (with `useKey`) fetches the security key options, asks the browser
 * for the key and sends the signed challenge. Resolves to the step-up token, or null when it
 * stopped (aborted, settled another way, no key asked for, or no credential). Throws what a step
 * throws; a failure to ready the session is thrown before the browser asks for the key.
 */
export async function readyAndUseSecurityKey(run: StepUpKeyRun): Promise<string | null> {
    const stopped = () => run.signal.aborted || run.settled();
    if (run.prepare) await run.prepare();
    if (!run.useKey || stopped()) return null;
    run.onReady?.();

    const options = await run.apiPost<any>('/auth/mfa/verify-stepup/webauthn-options', {});
    if (stopped()) return null;
    options.challenge = base64urlToBuffer(options.challenge);
    if (options.allowCredentials) {
        options.allowCredentials = options.allowCredentials.map((c: any) => ({ ...c, id: base64urlToBuffer(c.id) }));
    }

    const credential = await run.getCredential({ publicKey: options, signal: run.signal }) as PublicKeyCredential | null;
    if (!credential || stopped()) return null;

    const assertion = credential.response as AuthenticatorAssertionResponse;
    const data = await run.apiPost<{ mfaToken?: string; token?: string }>('/auth/mfa/verify-stepup/webauthn', {
        assertionResponse: {
            id: credential.id,
            rawId: bufferToBase64url(credential.rawId),
            type: credential.type,
            response: {
                authenticatorData: bufferToBase64url(assertion.authenticatorData),
                clientDataJSON: bufferToBase64url(assertion.clientDataJSON),
                signature: bufferToBase64url(assertion.signature),
                userHandle: assertion.userHandle ? bufferToBase64url(assertion.userHandle) : null,
            },
            clientExtensionResults: credential.getClientExtensionResults(),
        },
        operation: run.operation,
        ...stepUpTarget(run.targetId),
    });
    return data.mfaToken || data.token || '';
}
