import React, { useState, useEffect } from 'react';
import type { NoticeInput } from '@shared/notifications/notice';
import { InlineNotice } from '@shared/components/InlineNotice';
import { errorNotice } from '@shared-auth/api/notices';
import { clearSignedOut, readSignedOut, signedOutMessage, signedOutSeverity } from '@shared-auth/api/activity';
import { Link, useLocation, useNavigate } from 'react-router-dom';
import { apiLogin, apiChangePassword, apiGet } from '../api/client';
import type { ClaimedState } from './Claim';
import { setMfaSetupRequired } from '../components/auth';
import { useAuth } from '../context/AuthContext';
import { rememberReturnUrlOnSignInLoad, consumeReturnUrl, homeFor, signInPathKeepingReturn, type PortalUser } from '../portal';
import { CERTIFICATE_PICKER_HINT, loginErrorMessage, passwordChangeCopy } from './loginErrors';

const Login: React.FC = () => {
    const navigate = useNavigate();
    const { refresh: refreshAuth } = useAuth();
    // The claim page comes back here with the claimed account's username.
    const claimed = (useLocation().state as Partial<ClaimedState> | null)?.claimed;

    const [username, setUsername] = useState(claimed?.username ?? '');
    const [password, setPassword] = useState('');
    const [error, setError] = useState<NoticeInput | null>(null);
    const [loading, setLoading] = useState(false);

    // Password change form state
    const [showPasswordChange, setShowPasswordChange] = useState(false);
    const [passwordExpired, setPasswordExpired] = useState(false);
    const [newPassword, setNewPassword] = useState('');
    const [confirmNewPassword, setConfirmNewPassword] = useState('');
    const [changeSuccess, setChangeSuccess] = useState<string | null>(
        claimed ? 'Account claimed. Sign in with your new password.' : null);
    const [mtlsInfo, setMtlsInfo] = useState<{ enabled: boolean; subdomain?: string } | null>(null);
    // Why the last session ended, left by the client when the server refused it for idleness or
    // ended every session of the account for refresh-token reuse.
    const [signedOut, setSignedOut] = useState<{ text: string; severity: 'info' | 'warning' } | null>(() => {
        const notice = readSignedOut();
        return notice ? { text: signedOutMessage(notice), severity: signedOutSeverity(notice) } : null;
    });
    const leaveSignedOut = () => {
        clearSignedOut();
        setSignedOut(null);
    };

    useEffect(() => {
        // A portal page that found no session sends the browser here with returnUrl. Keep it
        // for the end of the flow, which may pass through MFA pages that drop the query; a load
        // without one forgets what an earlier visit kept (a shared workstation), unless it is a
        // failed certificate sign-in coming back.
        rememberReturnUrlOnSignInLoad(window.location.search);
        const params = new URLSearchParams(window.location.search);
        // A failed certificate sign-in comes back with ?error=<code>. Show its message, then drop
        // the code from the address bar so a reload does not show it again.
        const errorCode = params.get('error');
        const redirectError = loginErrorMessage(errorCode);
        if (redirectError) {
            setError(redirectError);
            params.delete('error');
            const query = params.toString();
            window.history.replaceState(window.history.state, '', window.location.pathname + (query ? `?${query}` : ''));
        }
        apiGet('/auth/mtls/auth-info').then(setMtlsInfo).catch(() => {});
        // Pre-login banner gate: if the server has a banner configured and the user has not
        // acknowledged it in this browser session, bounce to the dedicated consent page.
        // The banner text no longer renders inline on this login form.
        apiGet<{ banner: string | null; title: string | null }>('/auth/login-banner')
            .then(d => {
                if (d.banner && sessionStorage.getItem('loginBannerAcknowledged') !== '1') {
                    navigate(signInPathKeepingReturn('/banner', redirectError ? errorCode : null), { replace: true });
                }
            })
            .catch(() => { /* no banner configured or endpoint unreachable — fall through */ });
    }, [navigate]);

    /** Leaves the sign-in pages for a portal: the remembered returnUrl, else the account's home. */
    const finishSignIn = async () => {
        const me = await apiGet<PortalUser>('/api/v1/me').catch(() => null);
        window.location.replace(consumeReturnUrl() ?? homeFor(me));
    };

    const handleCertLogin = () => {
        if (!mtlsInfo?.enabled) return;
        leaveSignedOut();
        const loginPath = '/auth/mtls/login-redirect';
        if (mtlsInfo.subdomain) {
            window.location.href = `${mtlsInfo.subdomain}${loginPath}`;
        }
    };

    const handleLogin = async (e: React.FormEvent) => {
        e.preventDefault();
        leaveSignedOut();
        setLoading(true);
        setError(null);
        setChangeSuccess(null);

        try {
            const data = await apiLogin(username, password);

            if (data.requirePasswordChange) {
                // Password change required or password expired: show inline form
                setPasswordExpired(!!data.passwordExpired);
                setShowPasswordChange(true);
                setError(null);
            } else if (data.requiresMfa) {
                // MFA configured — clear any stale setup flag and redirect to verification
                setMfaSetupRequired(false);
                navigate('/mfa-verify', {
                    state: {
                        mfaToken: data.mfaToken,
                        method: data.method,
                        availableMethods: data.availableMethods,
                    },
                });
            } else if (data.mfaSetupRequired) {
                // First login, MFA not yet configured, or the only factor was a stopped client
                // certificate: redirect to setup, saying which.
                await refreshAuth();
                navigate('/mfa-setup', { state: { certificateFactorStopped: !!data.certificateFactorStopped } });
            } else {
                // Normal login. The portals live under their own basenames, so this is a full
                // navigation: back to where the browser was bounced from, or to the portal
                // that fits the account.
                setMfaSetupRequired(false);
                await finishSignIn();
            }
        } catch (err: any) {
            setError(errorNotice(err, 'Unexpected error'));
        } finally {
            setLoading(false);
        }
    };

    const handlePasswordChange = async (e: React.FormEvent) => {
        e.preventDefault();
        setLoading(true);
        setError(null);
        setChangeSuccess(null);

        if (newPassword !== confirmNewPassword) {
            setError('New password and confirmation do not match');
            setLoading(false);
            return;
        }

        try {
            await apiChangePassword(username, password, newPassword, confirmNewPassword);
            setChangeSuccess('Password changed successfully. Logging in...');
            setShowPasswordChange(false);

            // Update the stored password to the new one and auto-retry login
            setPassword(newPassword);
            setNewPassword('');
            setConfirmNewPassword('');

            // Auto-retry login with the new password
            const data = await apiLogin(username, newPassword);
            if (data.requiresMfa) {
                setMfaSetupRequired(false);
                navigate('/mfa-verify', {
                    state: {
                        mfaToken: data.mfaToken,
                        method: data.method,
                        availableMethods: data.availableMethods,
                    },
                });
            } else if (data.mfaSetupRequired) {
                navigate('/mfa-setup', { state: { certificateFactorStopped: !!data.certificateFactorStopped } });
            } else {
                setMfaSetupRequired(false);
                await finishSignIn();
            }
        } catch (err: any) {
            setError(errorNotice(err, 'Unexpected error'));
        } finally {
            setLoading(false);
        }
    };

    return (
        <div className="flex justify-center items-center min-h-screen bg-ground px-4 py-6">
            {!showPasswordChange ? (
                <form
                    onSubmit={handleLogin}
                    className="bg-raised p-5 sm:p-8 rounded-lg w-full max-w-md space-y-6 border border-line"
                >
                    <h2 className="text-2xl font-semibold text-center text-ink">ModularCA</h2>

                    {signedOut && !error && <InlineNotice severity={signedOut.severity} notice={signedOut.text} />}
                    {error && <InlineNotice notice={error} />}
                    {changeSuccess && <div className="bg-ok-soft border border-ok/40 text-ok text-sm text-center p-2 rounded">{changeSuccess}</div>}

                    <div>
                        <label className="block text-sm font-medium text-ink" htmlFor="login-username">Username</label>
                        <input
                            id="login-username"
                            name="username"
                            type="text"
                            autoComplete="username"
                            autoCapitalize="none"
                            autoCorrect="off"
                            spellCheck={false}
                            className="w-full bg-raised border border-line-strong text-ink rounded px-3 py-2 mt-1 focus:border-accent focus:outline-none"
                            value={username}
                            onChange={e => setUsername(e.target.value)}
                            required
                        />
                    </div>

                    <div>
                        <label className="block text-sm font-medium text-ink" htmlFor="login-password">Password</label>
                        <input
                            id="login-password"
                            name="password"
                            type="password"
                            className="w-full bg-raised border border-line-strong text-ink rounded px-3 py-2 mt-1 focus:border-accent focus:outline-none"
                            value={password}
                            onChange={e => setPassword(e.target.value)}
                            required
                            autoComplete="current-password"
                        />
                    </div>

                    <button
                        type="submit"
                        disabled={loading}
                        className="w-full bg-accent text-on-accent py-2 rounded hover:bg-accent-hover disabled:opacity-50 transition-colors"
                    >
                        {loading ? 'Logging in...' : 'Login'}
                    </button>

                    <Link
                        to="/claim"
                        className="block w-full text-center text-ink-muted hover:text-ink text-sm transition-colors"
                    >
                        Have a claim token?
                    </Link>

                    {mtlsInfo?.enabled && (
                        <>
                            <div className="flex items-center gap-3 my-4">
                                <div className="flex-1 h-px bg-line" />
                                <span className="text-xs text-ink-muted">or</span>
                                <div className="flex-1 h-px bg-line" />
                            </div>
                            <button
                                onClick={handleCertLogin}
                                type="button"
                                className="w-full px-4 py-2 text-sm font-medium border border-line-strong bg-raised text-ink rounded hover:bg-hover transition-colors flex items-center justify-center gap-2"
                            >
                                <svg className="w-4 h-4" fill="none" stroke="currentColor" viewBox="0 0 24 24"><path strokeLinecap="round" strokeLinejoin="round" strokeWidth={2} d="M15 7a2 2 0 012 2m4 0a6 6 0 01-7.743 5.743L11 17H9v2H7v2H4a1 1 0 01-1-1v-2.586a1 1 0 01.293-.707l5.964-5.964A6 6 0 1121 9z" /></svg>
                                Sign in with Certificate
                            </button>
                            <p className="text-xs text-ink-muted text-center mt-2">{CERTIFICATE_PICKER_HINT}</p>
                        </>
                    )}
                </form>
            ) : (
                <form
                    onSubmit={handlePasswordChange}
                    className="bg-raised p-5 sm:p-8 rounded-lg w-full max-w-md space-y-6 border border-line"
                >
                    <h2 className="text-2xl font-semibold text-center text-ink">{passwordChangeCopy(passwordExpired).title}</h2>
                    <p className="text-sm text-ink-muted text-center">
                        {passwordChangeCopy(passwordExpired).body}
                    </p>

                    {error && <InlineNotice notice={error} />}

                    <div>
                        <label className="block text-sm font-medium text-ink">Current Password</label>
                        <input
                            type="password"
                            className="w-full bg-raised border border-line-strong text-ink-muted rounded px-3 py-2 mt-1 focus:border-accent focus:outline-none"
                            value={password}
                            readOnly
                            autoComplete="current-password"
                        />
                    </div>

                    <div>
                        <label className="block text-sm font-medium text-ink">New Password</label>
                        <input
                            type="password"
                            className="w-full bg-raised border border-line-strong text-ink rounded px-3 py-2 mt-1 focus:border-accent focus:outline-none"
                            value={newPassword}
                            onChange={e => setNewPassword(e.target.value)}
                            required
                            autoFocus
                            autoComplete="new-password"
                        />
                    </div>

                    <div>
                        <label className="block text-sm font-medium text-ink">Confirm New Password</label>
                        <input
                            type="password"
                            className="w-full bg-raised border border-line-strong text-ink rounded px-3 py-2 mt-1 focus:border-accent focus:outline-none"
                            value={confirmNewPassword}
                            onChange={e => setConfirmNewPassword(e.target.value)}
                            required
                            autoComplete="new-password"
                        />
                    </div>

                    <button
                        type="submit"
                        disabled={loading}
                        className="w-full bg-accent text-on-accent py-2 rounded hover:bg-accent-hover disabled:opacity-50 transition-colors"
                    >
                        {loading ? 'Changing password...' : 'Change Password'}
                    </button>

                    <button
                        type="button"
                        onClick={() => { setShowPasswordChange(false); setPasswordExpired(false); setError(null); }}
                        className="w-full text-ink-muted hover:text-ink text-sm transition-colors"
                    >
                        Back to login
                    </button>
                </form>
            )}
        </div>
    );
};

export default Login;
