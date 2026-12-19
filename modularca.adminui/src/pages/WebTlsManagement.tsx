import React, { useState, useEffect } from 'react';
import { breakBetweenPairs } from '@shared/components/HexPairs';
import { Link } from 'react-router-dom';
import { displaySerial } from '@shared/serial';
import { InlineNotice } from '@shared/components/InlineNotice';
import type { NoticeInput } from '@shared/notifications/notice';
import { errorNotice } from '@shared-auth/api/notices';
import { copyText } from '@shared/clipboard';
import { useToast } from '@shared/context/ToastContext';
import { actionButton, actionButtonPrimary } from '@shared/components/actionButtons';
import { apiGet, apiPostWithMfa, apiBlob } from '../api/client';
import { useStepUp } from '../components/StepUpMfaContext';
import { StepUpOps } from '@shared/generated';
import { inputClass as inputCls, labelClass as labelCls, FieldHint } from '@shared/components/forms';
import ConfirmModal from '../components/ConfirmModal';
import { TypedEntryListEditor } from '@shared/components/TypedEntryListEditor';
import { type TypedEntry, entriesFromList, entriesToList, hasTypedEntryProblems } from '@shared/components/typedEntryList';
import { INFRA_SAN_TYPES } from '@shared/generalNames';
import { ML_DSA_CONSOLE_KEY_WARNING } from '@shared/keyFamily';
import { WEB_TLS_KEY_HINT, WEB_TLS_PQC_ONLY_EXEMPT, defaultKeySizeOf, formKeyOf, requestKeyAlgorithm } from './webTlsKey';
import {
    BADGE_TONE_CLASS, TEXT_TONE_CLASS, type WebTlsRenewalState, certificateFileName, colonised, expiryBadge,
    issuerLine, issuerNote, keyLine, keySizeLabel, renewalSummary, signingProfileOptions, subjectFields,
} from './webTlsStatus';
import { usePqcOnlyState } from '../hooks/usePqcOnlyState';
import { isInPqcOnly, spacesInPqcOnly } from './pqcOnly';
import { webTlsCards } from './webTlsLayout';
import { CardLayout } from '@shared/components/CardLayout';

interface WebTlsCertStatusResponse {
    serialNumber: string;
    commonName: string;
    organization: string;
    organizationalUnit: string;
    locality: string;
    state: string;
    country: string;
    sans: string[];
    notBefore: string;
    notAfter: string;
    daysUntilExpiry: number;
    isExpired: boolean;
    httpsPort: number;
    signingProfileId: string | null;
    signingProfileName: string | null;
    issuerName: string | null;
    issuerCaId: string | null;
    issuerIsRoot: boolean | null;
    keyAlgorithm: string | null;
    keySize: string | null;
    certificateId: string | null;
    sha256Fingerprint: string;
    httpsMode: string;
    renewalWindow: string;
    renewalCheckSchedule: string;
    renewalState: WebTlsRenewalState | null;
    renewalDueAt: string | null;
    renewalNextCheckAt: string | null;
}

interface ReissueFormState {
    commonName: string;
    organization: string;
    organizationalUnit: string;
    locality: string;
    state: string;
    country: string;
    sans: TypedEntry[];
    validityDays: number;
    signingProfileId: string;
    keyAlgorithm: string;
    keySize: string;
}

function formatDate(d: string | null | undefined): string {
    if (!d) return '-';
    return new Date(d).toLocaleString('en-US', {
        year: 'numeric',
        month: 'short',
        day: 'numeric',
        hour: '2-digit',
        minute: '2-digit',
    });
}

const emptyForm: ReissueFormState = {
    commonName: '',
    organization: '',
    organizationalUnit: '',
    locality: '',
    state: '',
    country: '',
    sans: [],
    validityDays: 397,
    signingProfileId: '',
    keyAlgorithm: 'ECDSA',
    keySize: '256',
};

/** The reissue form filled from the certificate in service, with its key as its request row records it (formKeyOf). */
function formFromStatus(status: WebTlsCertStatusResponse | null): ReissueFormState {
    if (!status) return emptyForm;
    const { keyAlgorithm, keySize } = formKeyOf(status.keyAlgorithm, status.keySize);
    return {
        commonName: status.commonName ?? '',
        organization: status.organization ?? '',
        organizationalUnit: status.organizationalUnit ?? '',
        locality: status.locality ?? '',
        state: status.state ?? '',
        country: status.country ?? '',
        sans: entriesFromList(status.sans, INFRA_SAN_TYPES),
        validityDays: 397,
        signingProfileId: status.signingProfileId ?? '',
        keyAlgorithm,
        keySize,
    };
}

/* Both cards fill their place on the card layout (webTlsLayout.ts) and lay their fields out by their own width. */
const cardClass = '@container bg-raised border border-line rounded-lg';

function downloadBlob(data: BlobPart, filename: string, mimeType: string) {
    const blob = new Blob([data], { type: mimeType });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url; a.download = filename; a.click();
    URL.revokeObjectURL(url);
}

const Field: React.FC<{ label: string; wide?: boolean; children: React.ReactNode }> = ({ label, wide, children }) => (
    <div className={wide ? '@xl:col-span-2' : undefined}>
        <dt className="text-xs text-ink-muted">{label}</dt>
        <dd className="text-ink">{children}</dd>
    </div>
);

/* ─── Current Certificate Card ─── */
const CurrentCertCard: React.FC<{
    status: WebTlsCertStatusResponse | null;
    loading: boolean;
    error: NoticeInput | null;
    onRefresh: () => void;
}> = ({ status, loading, error, onRefresh }) => {
    const { showToast } = useToast();
    const badge = status ? expiryBadge(status.daysUntilExpiry, status.isExpired) : null;
    const key = status ? keyLine(status.keyAlgorithm, status.keySize) : null;
    const issuer = status ? issuerLine(status) : null;
    const rootNote = status ? issuerNote(status) : null;
    const renewal = status ? renewalSummary(status, formatDate) : null;
    const fileName = certificateFileName(status?.commonName);

    // The certificate endpoints of Leaf Certificates, by the serial the database stores.
    const download = async (path: 'file' | 'chain') => {
        if (!status) return;
        try {
            const resp = await apiBlob(`/api/v1/admin/certificates/${status.serialNumber}/${path}`,
                path === 'file' ? { headers: { Accept: 'application/x-pem-file' } } : undefined);
            downloadBlob(await resp.text(), path === 'file' ? `${fileName}.pem` : `${fileName}-fullchain.pem`, 'application/x-pem-file');
        } catch (err: any) {
            showToast('error', err.message || 'Download failed');
        }
    };
    const copyFingerprint = async () => {
        if (!status?.sha256Fingerprint) return;
        if (await copyText(colonised(status.sha256Fingerprint))) showToast('success', 'Fingerprint copied');
        else showToast('error', 'Could not copy');
    };

    return (
        <div className={`${cardClass} p-6 space-y-4`}>
            <div className="flex items-center justify-between gap-3">
                <h3 className="text-ink font-semibold leading-6">Current Web TLS Certificate</h3>
                <button onClick={onRefresh} disabled={loading} className={actionButton}>
                    {loading ? 'Loading...' : 'Refresh'}
                </button>
            </div>

            {loading && (
                <div className="p-6 text-sm text-ink-muted text-center">
                    <div className="inline-block animate-spin rounded-full h-6 w-6 border-b-2 border-accent"></div>
                    <div className="mt-2">Loading certificate details...</div>
                </div>
            )}

            {error && !loading && (
                <InlineNotice notice={error} />
            )}

            {!loading && !error && status && (
                <>
                    <div className="bg-ground border border-line rounded p-4">
                        <dl className="grid grid-cols-1 @xl:grid-cols-2 gap-x-6 gap-y-3 text-sm">
                            {subjectFields(status).map((f) => (
                                <Field key={f.label} label={f.label}>{f.value}</Field>
                            ))}
                            <Field label="Serial Number">
                                <span className="data-mono break-all">{displaySerial(status.serialNumber)}</span>
                            </Field>
                            {status.sha256Fingerprint && (
                                <Field label="SHA-256 Fingerprint" wide>
                                    <span className="flex items-center gap-2">
                                        <code className="data-mono break-all select-all">{breakBetweenPairs(colonised(status.sha256Fingerprint))}</code>
                                        <button type="button" onClick={copyFingerprint} aria-label="Copy SHA-256 fingerprint"
                                            className="px-2 py-0.5 text-[11px] bg-sunken text-ink rounded hover:bg-hover transition-colors flex-shrink-0">Copy</button>
                                    </span>
                                </Field>
                            )}
                            <Field label="Subject Alternative Names" wide>
                                {status.sans && status.sans.length > 0 ? (
                                    <ul className="data-mono space-y-0.5">
                                        {status.sans.map((san, i) => (
                                            <li key={i}>{san}</li>
                                        ))}
                                    </ul>
                                ) : (
                                    <span className="text-ink-muted">(none)</span>
                                )}
                            </Field>
                            <Field label="Valid From">{formatDate(status.notBefore)}</Field>
                            <Field label="Valid To">
                                <span className="flex flex-wrap items-center gap-2">
                                    <span>{formatDate(status.notAfter)}</span>
                                    {badge && (
                                        <span className={`inline-flex items-center px-2 py-0.5 rounded text-xs leading-4 font-semibold ${BADGE_TONE_CLASS[badge.tone]}`}>
                                            {badge.label}
                                        </span>
                                    )}
                                </span>
                            </Field>
                            <Field label="Issuer">
                                {issuer?.to
                                    ? <Link to={issuer.to} className="underline decoration-dotted hover:decoration-solid">{issuer.name}</Link>
                                    : issuer?.name ?? '-'}
                            </Field>
                            <Field label="Signing Profile">{status.signingProfileName || '-'}</Field>
                            <Field label="Key">{key || '-'}</Field>
                            {renewal && (
                                <Field label="Renewal" wide>
                                    <span className={TEXT_TONE_CLASS[renewal.tone]}>{renewal.text}</span>
                                </Field>
                            )}
                        </dl>
                    </div>
                    {rootNote && <InlineNotice severity="info" notice={rootNote} />}
                    {status.certificateId && (
                        <div className="flex flex-wrap items-center gap-2">
                            <button type="button" onClick={() => download('file')} className={actionButton}>Download PEM</button>
                            <button type="button" onClick={() => download('chain')} className={actionButton}>Download chain (PEM)</button>
                            <Link to={`/certificates/${status.serialNumber}`} className={`${actionButton} inline-flex items-center`}>View in Leaf Certificates</Link>
                        </div>
                    )}
                </>
            )}
        </div>
    );
};

/* ─── Reissue Card ─── */
const ReissueCard: React.FC<{
    status: WebTlsCertStatusResponse | null;
    loading: boolean;
    onReissued: () => Promise<void>;
}> = ({ status, loading, onReissued }) => {
    const { requireStepUp } = useStepUp();
    const [open, setOpen] = useState(false);
    const [form, setForm] = useState<ReissueFormState>(emptyForm);
    const [submitting, setSubmitting] = useState(false);
    const [error, setError] = useState<string | null>(null);
    const [success, setSuccess] = useState<string | null>(null);
    const [signingProfiles, setSigningProfiles] = useState<any[]>([]);
    const { state: pqcOnly } = usePqcOnlyState();
    const pqcOnlyAnywhere = isInPqcOnly(pqcOnly, null) || spacesInPqcOnly(pqcOnly).length > 0;

    useEffect(() => {
        apiGet<any>('/api/v1/admin/signing-profiles')
            .then(data => setSigningProfiles(Array.isArray(data) ? data : (data.items || [])))
            .catch(() => {});
    }, []);

    useEffect(() => {
        if (status) setForm(formFromStatus(status));
    }, [status]);

    const [confirmReissue, setConfirmReissue] = useState(false);
    // The hostname this console is being reached on must survive the reissue, or the operator is
    // locked out the moment the new certificate is swapped in; nothing on this page can undo that.
    const consoleHost = typeof window !== 'undefined' ? window.location.hostname.toLowerCase() : '';
    // Compare the names alone: this matched the lines with their DNS:/IP: prefix still on, so the
    // console host never matched and the lock-out warning showed on every reissue.
    const requestedSans = form.sans.map((r) => r.value.trim().toLowerCase()).filter(Boolean);
    const sansInvalid = hasTypedEntryProblems(form.sans, INFRA_SAN_TYPES);
    const consoleHostCovered = !consoleHost || requestedSans.some((san) => san === consoleHost || (san.startsWith('*.') && consoleHost.endsWith(san.slice(1)) && !consoleHost.slice(0, -san.length + 1).includes('.')));
    const sizeLabel = keySizeLabel(form.keyAlgorithm);

    const cancel = () => {
        setOpen(false);
        setError(null);
        setForm(formFromStatus(status));
    };

    const handleReissue = async () => {
        setConfirmReissue(false);
        setError(null);
        setSuccess(null);

        // Never guess a key size. Falling back to 256 on an unparseable value is what turned a
        // P-384 reissue into a P-256 certificate without telling anyone.
        const keySize = parseInt(form.keySize, 10);
        if (!Number.isFinite(keySize) || keySize <= 0) {
            setError(`Unrecognized ${sizeLabel.toLowerCase()} "${form.keySize}" for ${form.keyAlgorithm}. Pick one from the ${sizeLabel} list.`);
            return;
        }

        setSubmitting(true);
        try {
            const body = {
                commonName: form.commonName || undefined,
                organization: form.organization || undefined,
                organizationalUnit: form.organizationalUnit || undefined,
                locality: form.locality || undefined,
                state: form.state || undefined,
                country: form.country || undefined,
                sans: entriesToList(form.sans).length > 0 ? entriesToList(form.sans) : undefined,
                validityDays: form.validityDays || undefined,
                signingProfileId: form.signingProfileId || undefined,
                keyAlgorithm: requestKeyAlgorithm(form.keyAlgorithm, form.keySize),
                keySize,
            };
            const result = await apiPostWithMfa<any>(
                '/api/v1/admin/webtls/reissue',
                body,
                requireStepUp,
                StepUpOps.ReissueCert,
                'webtls',
            );
            setSuccess(result.message || `Reissued. New serial: ${result.newSerialNumber ?? 'unknown'}`);
            setOpen(false);
            await onReissued();
        } catch (err: any) {
            if (err.message === 'Step-up MFA cancelled') {
                setSubmitting(false);
                return;
            }
            setError(err.message || 'Reissue failed');
        } finally {
            setSubmitting(false);
        }
    };


    return (
        <div className={`${cardClass} p-6 space-y-4`}>
            <h3 className="text-ink font-semibold leading-6">Reissue Web TLS Certificate</h3>

            {success && (
                <InlineNotice severity="success" notice={success} />
            )}

            {!open ? (
                <div className="space-y-3">
                    <p className="text-sm text-ink-muted">
                        A reissue makes a new key pair and certificate for this console and revokes the current
                        one as Superseded. You can change the names, the key and the issuing CA.
                    </p>
                    <button type="button" onClick={() => { setSuccess(null); setOpen(true); }} disabled={loading || !status} className={actionButton}>
                        Reissue…
                    </button>
                </div>
            ) : (
                <div className="space-y-4">
                    <InlineNotice severity="info" notice="A reissue is checked against the Web TLS certificate profile, the signing profile and the CA's name constraints; no request profile applies. New connections use the new certificate at once, with no restart. If it fails, the current one stays." />

                    {error && (
                        <InlineNotice notice={error} />
                    )}

                    <div className="grid grid-cols-1 @lg:grid-cols-2 gap-4">
                        <div>
                            <label className={labelCls}>Common Name (CN)</label>
                            <input
                                type="text"
                                value={form.commonName}
                                onChange={(e) => setForm({ ...form, commonName: e.target.value })}
                                disabled={submitting || loading}
                                className={inputCls}
                            />
                        </div>
                        <div>
                            <label className={labelCls}>Organization (O)</label>
                            <input
                                type="text"
                                value={form.organization}
                                onChange={(e) => setForm({ ...form, organization: e.target.value })}
                                disabled={submitting || loading}
                                className={inputCls}
                            />
                        </div>
                        <div>
                            <label className={labelCls}>Organizational Unit (OU)</label>
                            <input
                                type="text"
                                value={form.organizationalUnit}
                                onChange={(e) => setForm({ ...form, organizationalUnit: e.target.value })}
                                disabled={submitting || loading}
                                className={inputCls}
                            />
                        </div>
                        <div>
                            <label className={labelCls}>Locality (L)</label>
                            <input
                                type="text"
                                value={form.locality}
                                onChange={(e) => setForm({ ...form, locality: e.target.value })}
                                disabled={submitting || loading}
                                className={inputCls}
                            />
                        </div>
                        <div>
                            <label className={labelCls}>State (ST)</label>
                            <input
                                type="text"
                                value={form.state}
                                onChange={(e) => setForm({ ...form, state: e.target.value })}
                                disabled={submitting || loading}
                                className={inputCls}
                            />
                        </div>
                        <div>
                            <label className={labelCls}>Country (C)</label>
                            <input
                                type="text"
                                value={form.country}
                                onChange={(e) => setForm({ ...form, country: e.target.value.toUpperCase() })}
                                disabled={submitting || loading}
                                maxLength={2}
                                className={inputCls}
                            />
                        </div>
                    </div>

                    <div>
                        <span id="webtls-sans-label" className={labelCls}>Subject Alternative Names</span>
                        <TypedEntryListEditor id="webtls-sans" aria-label="Subject Alternative Names" aria-describedby="webtls-sans-hint"
                            value={form.sans} onChange={(sans) => setForm({ ...form, sans })}
                            types={INFRA_SAN_TYPES} addLabel="+ Add name" emptyText="No names." disabled={submitting || loading} />
                        {!consoleHostCovered && (
                            <FieldHint tone="warn">You are reaching this console as <span className="font-mono">{consoleHost}</span>, which is not in this list. Reissuing without it makes the console unreachable, and this page cannot undo that.</FieldHint>
                        )}
                        <FieldHint id="webtls-sans-hint">
                            DNS names and IP addresses only: the Web TLS certificate is built from a server-generated request that carries no other SAN types.
                        </FieldHint>
                    </div>

                    <div className="grid grid-cols-1 @2xl:grid-cols-3 gap-4">
                        <div>
                            <label className={labelCls}>Validity (days)</label>
                            <input
                                type="text"
                                inputMode="numeric"
                                value={form.validityDays}
                                onChange={(e) => { const v = e.target.value.replace(/\D/g, ''); setForm({ ...form, validityDays: v === '' ? '' as any : parseInt(v, 10) }); }}
                                disabled={submitting || loading}
                                className={inputCls}
                            />
                            <p className="mt-1 text-xs text-ink-muted">
                                Apple devices refuse a TLS server certificate valid for more than 825 days, from any CA.
                            </p>
                        </div>
                        <div>
                            <label className={labelCls}>Key Algorithm</label>
                            <select
                                value={form.keyAlgorithm}
                                onChange={(e) => {
                                    const algo = e.target.value;
                                    setForm({ ...form, keyAlgorithm: algo, keySize: defaultKeySizeOf(algo) });
                                }}
                                disabled={submitting || loading}
                                className={inputCls}
                            >
                                <option value="ECDSA">ECDSA</option>
                                <option value="RSA">RSA</option>
                                <option value="ML-DSA">ML-DSA</option>
                            </select>
                            <p className="mt-1 text-xs text-ink-muted">{WEB_TLS_KEY_HINT}</p>
                        </div>
                        <div>
                            <label className={labelCls}>{sizeLabel}</label>
                            <select
                                value={form.keySize}
                                onChange={(e) => setForm({ ...form, keySize: e.target.value })}
                                disabled={submitting || loading}
                                className={inputCls}
                            >
                                {form.keyAlgorithm === 'RSA' ? (
                                    <>
                                        <option value="2048">2048</option>
                                        <option value="3072">3072</option>
                                        <option value="4096">4096</option>
                                        <option value="7680">7680 (high compute)</option>
                                        <option value="8192">8192 (high compute)</option>
                                    </>
                                ) : form.keyAlgorithm === 'ML-DSA' ? (
                                    <>
                                        <option value="44">ML-DSA-44</option>
                                        <option value="65">ML-DSA-65</option>
                                        <option value="87">ML-DSA-87</option>
                                    </>
                                ) : (
                                    <>
                                        <option value="256">P-256</option>
                                        <option value="384">P-384</option>
                                        <option value="521">P-521</option>
                                    </>
                                )}
                            </select>
                            {form.keyAlgorithm === 'RSA' && (form.keySize === '7680' || form.keySize === '8192') && (
                                <p className="text-xs text-warn mt-1">
                                    ⚠ High-compute RSA — key generation may take 30+ seconds.
                                </p>
                            )}
                        </div>
                    </div>
                    {form.keyAlgorithm === 'ML-DSA' && (
                        <div id="webtls-mldsa-warning">
                            <InlineNotice severity="warning" notice={ML_DSA_CONSOLE_KEY_WARNING} />
                        </div>
                    )}
                    {pqcOnlyAnywhere && (
                        <div id="webtls-pqc-only-exempt">
                            <InlineNotice severity="info" notice={WEB_TLS_PQC_ONLY_EXEMPT} />
                        </div>
                    )}

                    <div>
                        <label className={labelCls}>Signing Profile (Issuing CA)</label>
                        <select
                            value={form.signingProfileId}
                            onChange={(e) => setForm({ ...form, signingProfileId: e.target.value })}
                            disabled={submitting || loading}
                            className={inputCls}
                        >
                            {signingProfileOptions(signingProfiles, status?.signingProfileId, status?.signingProfileName).map((o) => (
                                <option key={o.value || 'current'} value={o.value}>{o.label}</option>
                            ))}
                        </select>
                        <p className="mt-1 text-xs text-ink-muted">
                            Change the issuing CA by selecting a different signing profile.
                        </p>
                    </div>

                    <div className="flex flex-wrap items-center gap-2">
                        <button
                            type="button"
                            onClick={() => setConfirmReissue(true)}
                            disabled={submitting || loading || sansInvalid}
                            className={actionButtonPrimary}
                        >
                            {submitting ? 'Reissuing...' : 'Reissue Web TLS Certificate'}
                        </button>
                        <button type="button" onClick={cancel} disabled={submitting} className={actionButton}>
                            Cancel
                        </button>
                    </div>
                </div>
            )}
            <ConfirmModal
                isOpen={confirmReissue}
                title="Reissue the console's TLS certificate?"
                message={<>
                    <p>A new key pair is generated, the running certificate is swapped at once, and the current one is revoked as Superseded and stops validating.</p>
                    {!consoleHostCovered && <p className="mt-2 text-warn font-medium">The name you are connected as, {consoleHost}, is not among the requested names. You will lose access to this console.</p>}
                    {form.keyAlgorithm === 'ML-DSA' && <p className="mt-2 text-warn">{ML_DSA_CONSOLE_KEY_WARNING}</p>}
                </>}
                confirmLabel={consoleHostCovered ? 'Reissue' : 'Reissue anyway'}
                loading={submitting}
                onConfirm={handleReissue}
                onCancel={() => setConfirmReissue(false)}
            />
        </div>
    );
};

/* ─── Web TLS Management Page ─── */
const WebTlsManagement: React.FC = () => {
    const [status, setStatus] = useState<WebTlsCertStatusResponse | null>(null);
    const [loading, setLoading] = useState(true);
    const [loadError, setLoadError] = useState<NoticeInput | null>(null);

    const loadStatus = async () => {
        setLoading(true);
        setLoadError(null);
        try {
            const data = await apiGet<WebTlsCertStatusResponse>('/api/v1/admin/webtls');
            setStatus(data);
        } catch (err: any) {
            setLoadError(errorNotice(err, 'Failed to load Web TLS certificate'));
        } finally {
            setLoading(false);
        }
    };

    useEffect(() => {
        loadStatus();
    }, []);

    const nodes: Record<string, React.ReactNode> = {
        current: <CurrentCertCard status={status} loading={loading} error={loadError} onRefresh={loadStatus} />,
        reissue: <ReissueCard status={status} loading={loading} onReissued={loadStatus} />,
    };
    return (
        <div className="p-3 sm:p-6 space-y-4 sm:space-y-6">
            {/* The current certificate, with the reissue card beside it on a wide page (webTlsLayout.ts). */}
            <CardLayout header={(<>
                <h1 className="text-xl font-semibold text-ink">Web TLS Certificate</h1>
                <p className="text-sm text-ink-muted">
                    View and reissue the TLS certificate that protects the ModularCA admin and public
                    HTTPS endpoints.
                </p>
            </>)} cards={webTlsCards().map((c) => ({ ...c, content: nodes[c.id] }))} />
        </div>
    );
};

export default WebTlsManagement;
