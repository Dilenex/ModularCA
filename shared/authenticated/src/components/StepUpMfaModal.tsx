import React, { useState, useEffect, useRef } from 'react';
import { describeStepUpOperation } from './stepUpOpText';
import { readyAndUseSecurityKey, stepUpTarget } from './stepUpSecurityKey';

/**
 * Step-up MFA prompt, shared by adminui and userui.
 *
 * userui's copy was TOTP-only: 140 lines against adminui's 256, with no WebAuthn path at
 * all. A user whose only second factor is a security key could therefore not complete ANY
 * step-up-gated action in the user portal — not revoke their own certificate, not change
 * their email. The prompt appeared and there was nothing they could do with it.
 *
 * `apiPost` and `factors` are injected rather than imported so this file stays free of
 * app-local modules: each app binds its own client, and adminui already knows the user's
 * factors from its AuthContext while userui resolves them from /api/v1/me.
 */

/** Which second factors the user has enrolled. */
export interface MfaFactors {
    totp: boolean;
    webauthn: boolean;
}

export interface StepUpMfaModalProps {
    isOpen: boolean;
    operation: string;
    /** One target, or the list one prompt authorizes. */
    targetId?: string | string[];
    onSuccess: (mfaToken: string) => void;
    onCancel: () => void;
    /** The host app's authenticated POST. */
    apiPost: <T = any>(path: string, body?: object) => Promise<T>;
    /**
     * Readies the session when the prompt opens, before any factor is asked for (the client's
     * `prepareStepUp`): the browser asks for the security key only once this has succeeded, so a
     * failed renewal is reported before the key is touched. Omit and the key is asked for at once.
     */
    prepare?: () => Promise<void>;
    /**
     * Enrolled factors. When omitted the modal offers TOTP only — the safe default, since
     * attempting a WebAuthn ceremony for a user with no credential produces a browser error
     * rather than a useful prompt.
     */
    factors?: MfaFactors;
}

/**
 * The step-up prompt. When it opens, `prepare` readies the session first; only then does the
 * browser ask for the security key ({@link readyAndUseSecurityKey}), so a failed renewal is shown
 * before the key is touched, with a button to try the key again. An authenticator app code can be
 * typed meanwhile: its verification renews (or retries renewing) before the code is sent, so a
 * renewal failure never spends a code.
 */
export const StepUpMfaModal: React.FC<StepUpMfaModalProps> = ({
    isOpen, operation, targetId, onSuccess, onCancel, apiPost, factors, prepare,
}) => {
    const [code, setCode] = useState('');
    const [loading, setLoading] = useState(false);
    const [webauthnLoading, setWebauthnLoading] = useState(false);
    const [preparing, setPreparing] = useState(false);
    const [keyFailed, setKeyFailed] = useState(false);
    const [keyAttempt, setKeyAttempt] = useState(0);
    const [error, setError] = useState<string | null>(null);
    const abortRef = useRef<AbortController | null>(null);
    const settledRef = useRef(false);

    // Default to TOTP-only when the caller could not resolve the factors.
    const hasTotp = factors?.totp ?? true;
    const hasWebauthn = factors?.webauthn ?? false;

    useEffect(() => {
        if (!isOpen) {
            settledRef.current = false;
            return;
        }
        if (!hasWebauthn && !prepare) return;

        settledRef.current = false;
        const controller = new AbortController();
        abortRef.current = controller;

        (async () => {
            try {
                setKeyFailed(false);
                setPreparing(!!prepare);
                if (hasWebauthn) setWebauthnLoading(true);
                const token = await readyAndUseSecurityKey({
                    prepare,
                    useKey: hasWebauthn,
                    apiPost,
                    getCredential: (options) => navigator.credentials.get(options),
                    operation,
                    targetId,
                    signal: controller.signal,
                    settled: () => settledRef.current,
                    onReady: () => setPreparing(false),
                });
                if (token === null || settledRef.current) return;
                settledRef.current = true;
                setCode('');
                onSuccess(token);
            } catch (err: any) {
                if (controller.signal.aborted || settledRef.current) return;
                setKeyFailed(true);
                if (err.name !== 'AbortError' && err.name !== 'NotAllowedError') {
                    setError(err.message || 'Security key verification failed');
                }
            } finally {
                setPreparing(false);
                setWebauthnLoading(false);
            }
        })();

        return () => {
            controller.abort();
            abortRef.current = null;
        };
    }, [isOpen, hasWebauthn, operation, targetId, onSuccess, prepare, keyAttempt]);

    if (!isOpen) return null;

    const handleTotpSubmit = async (e: React.FormEvent) => {
        e.preventDefault();
        if (code.length !== 6 || settledRef.current) return;

        setLoading(true);
        setError(null);

        try {
            const data = await apiPost<{ mfaToken?: string; token?: string }>(
                '/auth/mfa/verify-stepup/totp',
                { code, operation, ...stepUpTarget(targetId) },
            );
            settledRef.current = true;
            abortRef.current?.abort();
            setCode('');
            onSuccess(data.mfaToken || data.token || '');
        } catch (err: any) {
            setError(err.message || 'Invalid verification code');
        } finally {
            setLoading(false);
        }
    };

    const handleCancel = () => {
        settledRef.current = true;
        abortRef.current?.abort();
        setCode('');
        setError(null);
        onCancel();
    };

    // Above every dialog (they stop at z-[60]): step-up is asked for from inside them. Toasts stay on top.
    return (
        <div className="fixed inset-0 z-[90] flex items-center justify-center">
            <div
                className="absolute inset-0 bg-scrim backdrop-blur-sm"
                onClick={handleCancel}
            />

            <div className="dialog-panel relative bg-raised border border-line rounded-lg shadow-xl w-full max-w-md mx-4 p-5 sm:p-6 space-y-5">
                <div className="text-center">
                    <h3 className="text-lg font-semibold text-ink">
                        Step-Up Verification Required
                    </h3>
                    <p className="text-sm text-ink-muted mt-1">
                        This operation requires additional authentication.
                        {hasTotp && hasWebauthn
                            ? ' Enter a TOTP code or tap your security key.'
                            : hasWebauthn
                            ? ' Tap your security key to continue.'
                            : ' Enter the 6-digit code from your authenticator app.'}
                    </p>
                </div>

                {error && (
                    <div className="bg-crit-soft border border-crit/40 text-crit text-sm text-center p-2 rounded">
                        {error}
                    </div>
                )}

                {/* WebAuthn — auto-triggered, shows status */}
                {hasWebauthn && (
                    <div className="bg-info-soft border border-info/40 rounded-lg p-4 text-center">
                        <div className="flex items-center justify-center gap-2">
                            {webauthnLoading ? (
                                <>
                                    <svg className="animate-pulse w-5 h-5 text-accent-ink" fill="none" stroke="currentColor" viewBox="0 0 24 24">
                                        <path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" />
                                    </svg>
                                    <span className="text-sm font-medium text-accent-ink">
                                        {preparing ? 'Getting your session ready...' : 'Waiting for security key...'}
                                    </span>
                                </>
                            ) : keyFailed ? (
                                <button
                                    type="button"
                                    onClick={() => { setError(null); setKeyAttempt((n) => n + 1); }}
                                    className="py-1.5 px-4 text-sm font-medium bg-sunken text-ink rounded hover:bg-hover transition-colors"
                                >
                                    Use security key again
                                </button>
                            ) : (
                                <span className="text-sm text-accent-ink">
                                    Security key ready
                                </span>
                            )}
                        </div>
                    </div>
                )}

                {/* TOTP — manual entry */}
                {hasTotp && (
                    <form onSubmit={handleTotpSubmit} className="space-y-4">
                        {hasWebauthn && (
                            <div className="flex items-center gap-3">
                                <div className="flex-1 border-t border-line-strong" />
                                <span className="text-xs text-ink-muted uppercase">or enter code</span>
                                <div className="flex-1 border-t border-line-strong" />
                            </div>
                        )}
                        <div>
                            <input
                                type="text"
                                inputMode="numeric"
                                pattern="[0-9]*"
                                maxLength={6}
                                autoComplete="one-time-code"
                                className="w-full bg-raised border border-line-strong text-ink rounded px-3 py-3 focus:border-accent focus:outline-none text-center text-2xl tracking-widest"
                                value={code}
                                onChange={(e) => setCode(e.target.value.replace(/\D/g, ''))}
                                placeholder="000000"
                                autoFocus={!hasWebauthn}
                                required
                            />
                        </div>
                        <button
                            type="submit"
                            disabled={loading || code.length !== 6}
                            className="w-full py-2 text-sm font-medium bg-accent text-on-accent rounded hover:bg-accent-hover disabled:opacity-50 transition-colors"
                        >
                            {loading ? 'Verifying...' : 'Verify Code'}
                        </button>
                    </form>
                )}

                <div className="flex justify-center">
                    <button
                        type="button"
                        onClick={handleCancel}
                        className="py-2 px-6 text-sm font-medium bg-sunken text-ink rounded hover:bg-hover transition-colors"
                    >
                        Cancel
                    </button>
                </div>

                <p className="text-xs text-ink-muted text-center">
                    {describeStepUpOperation(operation, targetId)} <span className="font-mono text-[10px] text-ink-muted">({operation})</span>
                    {Array.isArray(targetId) ? (
                        <>{' '} | {targetId.length} item{targetId.length === 1 ? '' : 's'}</>
                    ) : targetId && (
                        <>
                            {' '} | Target: <span className="font-mono text-ink-muted">{targetId}</span>
                        </>
                    )}
                </p>
            </div>
        </div>
    );
};
