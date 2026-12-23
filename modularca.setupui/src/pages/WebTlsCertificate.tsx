import React from 'react';
import { useAutoFocus } from '../hooks/useAutoFocus';
import { TypedEntryListEditor } from '@shared/components/TypedEntryListEditor';
import { type TypedEntry, entriesFromList, entriesToList, sameEntryLists } from '@shared/components/typedEntryList';
import { INFRA_SAN_TYPES } from '@shared/generalNames';
import { ML_DSA_CONSOLE_KEY_WARNING, POST_QUANTUM_ENROLLMENT_WARNING, SLH_DSA_CONSOLE_KEY_WARNING } from '@shared/keyFamily';
import { consoleKeyNotice } from './pqcOnlySetup';

export type TlsKeyAlgorithm = 'ECDSA' | 'RSA' | 'Ed25519' | 'ML-DSA' | 'SLH-DSA';

export interface WebTlsCertificateData {
    commonName: string;
    organization: string;
    organizationalUnit: string;
    locality: string;
    state: string;
    country: string;
    sans: string[];
    validityDays: number;
    keyAlgorithm: TlsKeyAlgorithm;
    keySize: string;
}

interface WebTlsCertificateProps {
    data: WebTlsCertificateData;
    /** Whether PQC Only was chosen on the root CA step: the step then says what the mode makes of the key. */
    pqcOnly?: boolean;
    /** Whether the Issuing CA step creates one: it signs this certificate, otherwise the root does. */
    issuingCa: boolean;
    onChange: (data: WebTlsCertificateData) => void;
    onResetFromNetwork: () => void;
}

/// <summary>
/// Web TLS certificate configuration step for the setup wizard.
/// Collects the subject, SANs, HTTPS port, and validity used for the
/// management UI TLS certificate issued at the first start after setup.
/// </summary>
const WebTlsCertificate: React.FC<WebTlsCertificateProps> = ({ data, pqcOnly = false, issuingCa, onChange, onResetFromNetwork }) => {
    const pqcOnlyNotice = pqcOnly ? consoleKeyNotice(data.keyAlgorithm) : null;
    const autoFocusRef = useAutoFocus<HTMLInputElement>();
    // The rows are kept here so a blank row being filled in survives; `data.sans` holds only the
    // entries with a value. They are rebuilt when `data.sans` changes from outside (re-derived
    // from the Network step), not when it changes because of an edit here.
    const [sanRows, setSanRows] = React.useState<TypedEntry[]>(() => entriesFromList(data.sans, INFRA_SAN_TYPES));
    React.useEffect(() => {
        setSanRows((rows) => (sameEntryLists(entriesToList(rows), data.sans, INFRA_SAN_TYPES) ? rows : entriesFromList(data.sans, INFRA_SAN_TYPES)));
    }, [data.sans]);

    const changeSans = (rows: TypedEntry[]) => {
        setSanRows(rows);
        onChange({ ...data, sans: entriesToList(rows) });
    };

    return (
        <div className="space-y-6">
            <div>
                <h2 className="text-2xl font-bold text-ink">Web TLS Certificate</h2>
                <p className="text-ink-muted mt-1">
                    Configure the TLS certificate that secures the ModularCA management UI and API.
                </p>
            </div>

            {/* Info box */}
            <div className="bg-info-soft border border-info/40 rounded-lg p-4 space-y-3">
                <p className="text-sm text-info">
                    This certificate is issued when the server first starts after setup, using
                    the Web TLS Certificate Profile and {issuingCa ? "the Issuing CA's" : "your root CA's"} signing profile. The fields below are checked
                    against the rules for this certificate before setup goes on: a common name, and at least one DNS name or IP address. Organization and
                    Organizational Unit are optional — leave them blank if the cert should not carry organizational
                    identity.
                </p>
                <div className="flex items-center justify-between gap-3 pt-1 border-t border-accent/40">
                    <p className="text-xs text-accent-ink">
                        Common Name and SANs were pre-filled from the Network step. If you've changed the Public Domain or mTLS subdomain since, re-derive them here.
                    </p>
                    <button
                        type="button"
                        onClick={onResetFromNetwork}
                        className="shrink-0 px-3 py-1.5 text-xs font-medium bg-raised border border-accent/40 text-accent-ink rounded hover:bg-accent-soft transition-colors"
                    >
                        Reset from Network settings
                    </button>
                </div>
            </div>

            {/* Subject */}
            <div className="space-y-4">
                <h3 className="text-lg font-semibold text-ink">Subject</h3>

                <div>
                    <label htmlFor="webTlsCommonName" className="block text-sm font-medium text-ink mb-1">
                        Common Name <span className="text-crit">*</span>
                    </label>
                    <input
                        ref={autoFocusRef}
                        id="webTlsCommonName"
                        type="text"
                        required
                        value={data.commonName}
                        onChange={e => onChange({ ...data, commonName: e.target.value })}
                        placeholder="modularca.local"
                        className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                    />
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                        <label htmlFor="webTlsOrganization" className="block text-sm font-medium text-ink mb-1">
                            Organization (O)
                        </label>
                        <input
                            id="webTlsOrganization"
                            type="text"
                            maxLength={64}
                            value={data.organization}
                            onChange={e => onChange({ ...data, organization: e.target.value })}
                            placeholder="(optional)"
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                        />
                    </div>
                    <div>
                        <label htmlFor="webTlsOrganizationalUnit" className="block text-sm font-medium text-ink mb-1">
                            Organizational Unit (OU)
                        </label>
                        <input
                            id="webTlsOrganizationalUnit"
                            type="text"
                            maxLength={64}
                            value={data.organizationalUnit}
                            onChange={e => onChange({ ...data, organizationalUnit: e.target.value })}
                            placeholder="(optional)"
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                        />
                    </div>
                    <div>
                        <label htmlFor="webTlsLocality" className="block text-sm font-medium text-ink mb-1">
                            Locality / City
                        </label>
                        <input
                            id="webTlsLocality"
                            type="text"
                            value={data.locality}
                            onChange={e => onChange({ ...data, locality: e.target.value })}
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                        />
                    </div>
                    <div>
                        <label htmlFor="webTlsState" className="block text-sm font-medium text-ink mb-1">
                            State / Province
                        </label>
                        <input
                            id="webTlsState"
                            type="text"
                            value={data.state}
                            onChange={e => onChange({ ...data, state: e.target.value })}
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                        />
                    </div>
                    <div>
                        <label htmlFor="webTlsCountry" className="block text-sm font-medium text-ink mb-1">
                            Country
                        </label>
                        <input
                            id="webTlsCountry"
                            type="text"
                            maxLength={2}
                            value={data.country}
                            onChange={e => onChange({ ...data, country: e.target.value.toUpperCase() })}
                            placeholder="US"
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent uppercase"
                        />
                        <p className="text-xs text-ink-muted mt-1">2-letter ISO country code.</p>
                    </div>
                </div>
            </div>

            {/* SANs */}
            <div className="border-t border-line pt-6 space-y-4">
                <h3 className="text-lg font-semibold text-ink">Subject Alternative Names</h3>

                <div>
                    <TypedEntryListEditor
                        id="webTlsSans"
                        aria-label="Subject Alternative Names"
                        aria-describedby="webTlsSans-hint"
                        value={sanRows}
                        onChange={changeSans}
                        types={INFRA_SAN_TYPES}
                        addLabel="+ Add name"
                        emptyText="No names."
                    />
                    <p id="webTlsSans-hint" className="text-xs text-ink-muted mt-1">
                        DNS names and IP addresses only; the certificate is built from a request that carries no other SAN types.
                        Paste several lines to add one row each.
                    </p>
                </div>
            </div>

            {/* Key Algorithm */}
            <div className="border-t border-line pt-6 space-y-4">
                <h3 className="text-lg font-semibold text-ink">Key</h3>
                <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                    <div>
                        <label htmlFor="webTlsKeyAlgo" className="block text-sm font-medium text-ink mb-1">
                            Key Algorithm
                        </label>
                        <select
                            id="webTlsKeyAlgo"
                            value={data.keyAlgorithm}
                            onChange={e => {
                                const algo = e.target.value as TlsKeyAlgorithm;
                                const defaultSize = algo === 'ECDSA' ? '256' : algo === 'RSA' ? '2048' : algo === 'ML-DSA' ? '65' : algo === 'SLH-DSA' ? '128f' : '';
                                onChange({ ...data, keyAlgorithm: algo, keySize: defaultSize });
                            }}
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                        >
                            <option value="ECDSA">ECDSA (recommended)</option>
                            <option value="RSA">RSA</option>
                            <option value="Ed25519">Ed25519</option>
                            <option value="ML-DSA">ML-DSA (FIPS 204 — Post-Quantum)</option>
                            <option value="SLH-DSA">SLH-DSA (FIPS 205 — Post-Quantum)</option>
                        </select>
                    </div>
                    {data.keyAlgorithm !== 'Ed25519' && (
                    <div>
                        <label htmlFor="webTlsKeySize" className="block text-sm font-medium text-ink mb-1">
                            Key Size
                        </label>
                        <select
                            id="webTlsKeySize"
                            value={data.keySize}
                            onChange={e => onChange({ ...data, keySize: e.target.value })}
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                        >
                            {data.keyAlgorithm === 'RSA' ? (
                                <>
                                    <option value="2048">2048</option>
                                    <option value="3072">3072</option>
                                    <option value="4096">4096</option>
                                    <option value="7680">7680 (high compute)</option>
                                    <option value="8192">8192 (high compute)</option>
                                </>
                            ) : data.keyAlgorithm === 'ML-DSA' ? (
                                <>
                                    <option value="44">ML-DSA-44</option>
                                    <option value="65">ML-DSA-65</option>
                                    <option value="87">ML-DSA-87</option>
                                </>
                            ) : data.keyAlgorithm === 'SLH-DSA' ? (
                                <>
                                    <option value="128f">SLH-DSA-128f</option>
                                    <option value="128s">SLH-DSA-128s</option>
                                    <option value="192f">SLH-DSA-192f</option>
                                    <option value="192s">SLH-DSA-192s</option>
                                    <option value="256f">SLH-DSA-256f</option>
                                    <option value="256s">SLH-DSA-256s</option>
                                </>
                            ) : (
                                <>
                                    <option value="256">P-256</option>
                                    <option value="384">P-384</option>
                                    <option value="521">P-521</option>
                                </>
                            )}
                        </select>
                        {data.keyAlgorithm === 'RSA' && (data.keySize === '7680' || data.keySize === '8192') && (
                            <p className="text-xs text-warn mt-1">
                                ⚠ High-compute RSA — key generation may take 30+ seconds.
                            </p>
                        )}
                    </div>
                    )}
                </div>
                {/* Under PQC Only, one notice says which case the chosen key is; an Ed25519 key is refused. */}
                {pqcOnlyNotice && (
                    <p id="webTlsPqcOnlyNotice" role="note"
                        className={pqcOnlyNotice.severity === 'warning' ? 'text-xs text-warn' : 'text-xs text-info bg-info-soft border border-info/40 rounded p-2'}>
                        {pqcOnlyNotice.text}
                    </p>
                )}
                {/* The console's own certificate: a key the browser or this host cannot use
                    leaves the console unreachable. The choice stays; the warning says what it risks. */}
                {data.keyAlgorithm === 'ML-DSA' && (
                    <p id="webTlsKeyWarning" role="note" className="text-xs text-warn">⚠ {ML_DSA_CONSOLE_KEY_WARNING}</p>
                )}
                {data.keyAlgorithm === 'SLH-DSA' && (
                    <p id="webTlsKeyWarning" role="note" className="text-xs text-warn">⚠ {SLH_DSA_CONSOLE_KEY_WARNING}</p>
                )}
                {(data.keyAlgorithm === 'ML-DSA' || data.keyAlgorithm === 'SLH-DSA') && (
                    <p id="webTlsEnrollmentWarning" role="note" className="text-xs text-warn">⚠ {POST_QUANTUM_ENROLLMENT_WARNING}</p>
                )}
                {data.keyAlgorithm === 'Ed25519' && !pqcOnly && (
                    <p id="webTlsKeyWarning" role="note" className="text-xs text-warn">
                        ⚠ Ed25519 web TLS may not be supported: some hosts cannot load the key and many browsers
                        refuse it, so the console may be unreachable. A later reissue or renewal uses ECDSA or RSA.
                    </p>
                )}
            </div>

            {/* Validity */}
            <div className="border-t border-line pt-6 space-y-4">
                <h3 className="text-lg font-semibold text-ink">Validity</h3>

                <div>
                    <label htmlFor="webTlsValidityDays" className="block text-sm font-medium text-ink mb-1">
                        Validity (days)
                    </label>
                    <input
                        id="webTlsValidityDays"
                        type="text"
                        inputMode="numeric"
                        value={data.validityDays}
                        onChange={e => { const v = e.target.value.replace(/\D/g, ''); onChange({ ...data, validityDays: v === '' ? ('' as any) : parseInt(v) }); }}
                        onBlur={() => { if (!data.validityDays) onChange({ ...data, validityDays: 365 }); }}
                        className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                    />
                    <p className="text-xs text-ink-muted mt-1">
                        Apple devices refuse a TLS server certificate valid for more than 825 days, from any CA.
                    </p>
                </div>
            </div>
        </div>
    );
};

export default WebTlsCertificate;
