import React, { useEffect, useState } from 'react';
import { useAutoFocus } from '../hooks/useAutoFocus';
import { SLH_DSA_HIGH_COMPUTE_NOTICE, isHighComputeSlhDsa } from '@shared/slhDsa';
import {
    COMPOSITE_CA_WARNING, COMPOSITE_FAMILY, COMPOSITE_HIGH_COMPUTE_NOTICE, COMPOSITE_WHAT_IT_IS,
    compositeDetail, isHighComputeComposite,
} from '@shared/compositeMlDsa';
import {
    type DefaultKeyFamilyName, DEFAULT_KEY_FAMILY_HINT, DEFAULT_TO_POST_QUANTUM_LABEL, POST_QUANTUM_ENROLLMENT_WARNING, POST_QUANTUM_ROOT_CONSOLE_WARNING, defaultKeyFamilyOf,
} from '@shared/keyFamily';
import {
    ROOT_KEY_VARIANTS as keySizeOptions, defaultRootKeyVariant, isPostQuantumRoot, rootKeyVariantLabel, rootKeyVariantOptionLabel,
    showsConsoleCertificateWarning, withDefaultKeyFamily, type KeyAlgorithm,
} from './rootKey';
import { rootNameProblem } from './issuingCa';
import { PQC_ONLY_CLASSICAL_HELD_NOTICE, PQC_ONLY_SETUP_HINT, PQC_ONLY_SETUP_LABEL, rootKeyFamilyChoices, withPqcOnly } from './pqcOnlySetup';

export type { KeyAlgorithm } from './rootKey';

export interface RootCaData {
    commonName: string;
    organizationalUnit: string;
    locality: string;
    state: string;
    country: string;
    keyAlgorithm: KeyAlgorithm;
    keySize: string;
    validityYears: number;
    /** What the instance pre-selects for keys after setup; sent as rootCa.defaultKeyFamily. */
    defaultKeyFamily: DefaultKeyFamilyName;
    /** Whether the instance starts in PQC Only mode; sent as pqcOnly. */
    pqcOnly: boolean;
}

interface RootCaConfigProps {
    data: RootCaData;
    orgName: string;
    /** Sent as X-Setup-Token when asking the server which chains it cannot check. */
    setupToken?: string;
    onChange: (data: RootCaData) => void;
}

const RootCaConfig: React.FC<RootCaConfigProps> = ({ data, orgName, setupToken, onChange }) => {
    const autoFocusRef = useAutoFocus<HTMLInputElement>();

    // The root key algorithms whose chains this server cannot check (GET /setup/defaults).
    // Empty until the answer arrives and when it does not: no warning is shown on a guess.
    const [unverifiable, setUnverifiable] = useState<string[]>([]);
    useEffect(() => {
        let cancelled = false;
        (async () => {
            try {
                const res = await fetch('/api/v1/setup/defaults', {
                    headers: setupToken ? { 'X-Setup-Token': setupToken } : {},
                    signal: AbortSignal.timeout(5000),
                });
                if (!res.ok) return;
                const body = await res.json();
                const list = body?.unverifiableChainAlgorithms;
                if (!cancelled && Array.isArray(list)) setUnverifiable(list.filter((x: unknown): x is string => typeof x === 'string'));
            } catch {
                // Offline or refused: the browser warning below still stands.
            }
        })();
        return () => { cancelled = true; };
    }, [setupToken]);
    const chainUnverifiable = unverifiable.some(a => a.toLowerCase() === data.keyAlgorithm.toLowerCase());
    const defaultFamily = defaultKeyFamilyOf(data.defaultKeyFamily);
    // The org-name -> common-name auto-fill lives in App, where the wizard state lives. It ran
    // here as a mount effect, and this component unmounts whenever the step changes: revisiting
    // the step re-ran it, and its `endsWith(' Root CA')` guard matched almost any real CA name,
    // so a hand-edited common name was silently reverted just by navigating back and forward.

    const handleAlgorithmChange = (alg: KeyAlgorithm) => {
        const sizes = keySizeOptions[alg];
        onChange({ ...data, keyAlgorithm: alg, keySize: sizes.length > 0 ? defaultRootKeyVariant(alg) : '' });
    };

    // Build subject DN preview
    const dnParts: string[] = [];
    if (data.commonName.trim()) dnParts.push(`CN=${data.commonName.trim()}`);
    if (orgName.trim()) dnParts.push(`O=${orgName.trim()}`);
    if (data.organizationalUnit.trim()) dnParts.push(`OU=${data.organizationalUnit.trim()}`);
    if (data.locality.trim()) dnParts.push(`L=${data.locality.trim()}`);
    if (data.state.trim()) dnParts.push(`ST=${data.state.trim()}`);
    if (data.country.trim()) dnParts.push(`C=${data.country.trim()}`);
    const subjectDn = dnParts.join(', ');

    const nameProblem = rootNameProblem(data.commonName);

    return (
        <div className="space-y-6">
            <div>
                <h2 className="text-2xl font-bold text-ink">Root CA Configuration</h2>
                <p className="text-ink-muted mt-1">
                    Configure the root certificate authority that will anchor your PKI trust chain.
                </p>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="md:col-span-2">
                    <label htmlFor="cn" className="block text-sm font-medium text-ink mb-1">
                        Common Name <span className="text-crit">*</span>
                    </label>
                    <input
                        ref={autoFocusRef}
                        id="cn"
                        type="text"
                        required
                        value={data.commonName}
                        onChange={e => onChange({ ...data, commonName: e.target.value })}
                        placeholder="My Root CA"
                        aria-invalid={nameProblem ? true : undefined}
                        aria-describedby={nameProblem ? 'cnError' : undefined}
                        className={`w-full px-3 py-2 bg-raised border ${nameProblem ? 'border-crit' : 'border-line-strong'} rounded text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent`}
                    />
                    {nameProblem && <p id="cnError" role="alert" className="text-sm text-crit mt-1">{nameProblem}</p>}
                </div>

                <div className="md:col-span-2">
                    <label htmlFor="ou" className="block text-sm font-medium text-ink mb-1">
                        Organizational Unit
                    </label>
                    <input
                        id="ou"
                        type="text"
                        value={data.organizationalUnit}
                        onChange={e => onChange({ ...data, organizationalUnit: e.target.value })}
                        placeholder="IT Security"
                        className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                    />
                </div>

                <div>
                    <label htmlFor="locality" className="block text-sm font-medium text-ink mb-1">
                        Location
                    </label>
                    <input
                        id="locality"
                        type="text"
                        value={data.locality}
                        onChange={e => onChange({ ...data, locality: e.target.value })}
                        placeholder="San Francisco"
                        className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                    />
                </div>

                <div>
                    <label htmlFor="state" className="block text-sm font-medium text-ink mb-1">
                        State
                    </label>
                    <input
                        id="state"
                        type="text"
                        value={data.state}
                        onChange={e => onChange({ ...data, state: e.target.value })}
                        placeholder="California"
                        className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                    />
                </div>

                <div>
                    <label htmlFor="country" className="block text-sm font-medium text-ink mb-1">
                        Country
                    </label>
                    <input
                        id="country"
                        type="text"
                        value={data.country}
                        onChange={e => onChange({ ...data, country: e.target.value.toUpperCase().slice(0, 2) })}
                        placeholder="US"
                        maxLength={2}
                        className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                    />
                </div>
            </div>

            {/* Key configuration */}
            <div className="border-t border-line pt-6 space-y-4">
                <h3 className="text-lg font-semibold text-ink">Key Configuration</h3>

                <div>
                    <label htmlFor="pqcOnly" className="flex items-center gap-2 text-sm font-medium text-ink">
                        <input
                            id="pqcOnly"
                            type="checkbox"
                            checked={data.pqcOnly}
                            onChange={e => onChange(withPqcOnly(data, e.target.checked))}
                            aria-describedby="pqcOnlyHint"
                            className="h-4 w-4 rounded border-line-strong text-accent focus:ring-accent"
                        />
                        {PQC_ONLY_SETUP_LABEL}
                    </label>
                    <p id="pqcOnlyHint" className="text-xs text-ink-muted mt-1">{PQC_ONLY_SETUP_HINT}</p>
                    {data.pqcOnly && (
                        <p id="pqcOnlyClassicalHeld" role="note" className="text-xs text-info mt-2">{PQC_ONLY_CLASSICAL_HELD_NOTICE}</p>
                    )}
                </div>

                <div>
                    <label htmlFor="defaultPostQuantum" className="flex items-center gap-2 text-sm font-medium text-ink">
                        <input
                            id="defaultPostQuantum"
                            type="checkbox"
                            checked={defaultFamily === 'PostQuantum'}
                            disabled={data.pqcOnly}
                            onChange={e => onChange(withDefaultKeyFamily(data, e.target.checked ? 'PostQuantum' : 'Classical'))}
                            aria-describedby="defaultPostQuantumHint"
                            className="h-4 w-4 rounded border-line-strong text-accent focus:ring-accent disabled:opacity-60"
                        />
                        {DEFAULT_TO_POST_QUANTUM_LABEL}
                    </label>
                    <p id="defaultPostQuantumHint" className="text-xs text-ink-muted mt-1">{DEFAULT_KEY_FAMILY_HINT}</p>
                    {showsConsoleCertificateWarning(data.keyAlgorithm, defaultFamily) && (
                        <p id="rootConsoleCertificateWarning" role="note" className="text-xs text-warn mt-2">{POST_QUANTUM_ROOT_CONSOLE_WARNING}</p>
                    )}
                    {isPostQuantumRoot(data.keyAlgorithm) && (
                        <p id="rootEnrollmentWarning" role="note" className="text-xs text-warn mt-2">{POST_QUANTUM_ENROLLMENT_WARNING}</p>
                    )}
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <div>
                        <label htmlFor="keyAlg" className="block text-sm font-medium text-ink mb-1">
                            Key Algorithm
                        </label>
                        <select
                            id="keyAlg"
                            value={data.keyAlgorithm}
                            onChange={e => handleAlgorithmChange(e.target.value as KeyAlgorithm)}
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                        >
                            {rootKeyFamilyChoices(defaultFamily, data.pqcOnly).map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
                        </select>
                        {data.keyAlgorithm === COMPOSITE_FAMILY && (
                            <p id="rootCompositeWarning" role="note" className="text-xs text-warn mt-2">{COMPOSITE_CA_WARNING}</p>
                        )}
                        {data.keyAlgorithm === 'Ed25519' && (
                            <p className="text-xs text-warn mt-2">
                                ⚠ Firefox, Chrome, and Safari reject this algorithm as a root trust anchor (SEC_ERROR_UNSUPPORTED_KEYALG on import). Pick <strong>ECDSA</strong> or <strong>RSA</strong> if end users will install this Root CA into their browser trust store.
                            </p>
                        )}
                        {data.keyAlgorithm === 'ML-DSA' && (
                            <p className="text-xs text-warn mt-2">
                                ⚠ Few browsers accept an ML-DSA root: Edge on Windows 11 opened the console under one, Firefox did not. Pick <strong>ECDSA</strong> or <strong>RSA</strong> if end users will install this Root CA into their browser trust store.
                            </p>
                        )}
                        {data.keyAlgorithm === 'SLH-DSA' && (
                            <p className="text-xs text-warn mt-2">
                                ⚠ No browser has been tested with an SLH-DSA root, so browsers may refuse it. Pick <strong>ECDSA</strong> or <strong>RSA</strong> if end users will install this Root CA into their browser trust store.
                            </p>
                        )}
                        {chainUnverifiable && (
                            <p id="rootChainWarning" role="note" className="text-xs text-warn mt-2">
                                ⚠ This server cannot check a certificate signed with {data.keyAlgorithm}. With this root, certificate sign-in and mTLS refuse every certificate issued under it. Pick <strong>ECDSA</strong> or <strong>RSA</strong> to use them.
                            </p>
                        )}
                    </div>

                    {keySizeOptions[data.keyAlgorithm].length > 0 && (
                        <div>
                            <label htmlFor="keySize" className="block text-sm font-medium text-ink mb-1">
                                {rootKeyVariantLabel(data.keyAlgorithm)}
                            </label>
                            <select
                                id="keySize"
                                value={data.keySize}
                                onChange={e => onChange({ ...data, keySize: e.target.value })}
                                className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                            >
                                {keySizeOptions[data.keyAlgorithm].map(size => (
                                    <option key={size} value={size}>
                                        {rootKeyVariantOptionLabel(data.keyAlgorithm, size)}
                                    </option>
                                ))}
                            </select>
                            {data.keyAlgorithm === 'RSA' && (
                                <p className="text-xs text-ink-muted mt-1">
                                    A CA's RSA key is at least 3072 bits: NIST SP 800-57 accepts RSA 2048 only through 2030, and a root made today is relied on well beyond that.
                                </p>
                            )}
                            {data.keyAlgorithm === 'RSA' && (data.keySize === '7680' || data.keySize === '8192') && (
                                <p className="text-xs text-warn mt-1">
                                    ⚠ High-compute RSA — key generation may take 30+ seconds.
                                </p>
                            )}
                            {data.keyAlgorithm === COMPOSITE_FAMILY && (
                                <p className="text-xs text-ink-muted mt-1">
                                    <span className="data-mono">{data.keySize}</span>: {compositeDetail(data.keySize)}. {COMPOSITE_WHAT_IT_IS} It has no key size.
                                </p>
                            )}
                            {data.keyAlgorithm === COMPOSITE_FAMILY && isHighComputeComposite(data.keySize) && (
                                <p className="text-xs text-warn mt-1">{COMPOSITE_HIGH_COMPUTE_NOTICE}</p>
                            )}
                            {data.keyAlgorithm === 'SLH-DSA' && isHighComputeSlhDsa(data.keySize) && (
                                <p className="text-xs text-warn mt-1">{SLH_DSA_HIGH_COMPUTE_NOTICE}</p>
                            )}
                        </div>
                    )}

                    <div>
                        <label htmlFor="validity" className="block text-sm font-medium text-ink mb-1">
                            Validity Period (years)
                        </label>
                        <input
                            id="validity"
                            type="text"
                            inputMode="numeric"
                            value={data.validityYears}
                            onChange={e => { const v = e.target.value.replace(/\D/g, ''); onChange({ ...data, validityYears: v === '' ? ('' as any) : parseInt(v) }); }}
                            onBlur={() => { if (!data.validityYears) onChange({ ...data, validityYears: 25 }); }}
                            className="w-full px-3 py-2 bg-raised border border-line-strong rounded text-ink focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent"
                        />
                    </div>
                </div>
            </div>

            {/* Subject DN preview */}
            {subjectDn && (
                <div className="bg-info-soft border border-info/40 rounded-lg p-4">
                    <p className="text-xs font-medium text-accent-ink uppercase tracking-wide mb-1">Subject DN Preview</p>
                    <p className="text-ink data-mono break-all">{subjectDn}</p>
                </div>
            )}
        </div>
    );
};

export default RootCaConfig;
