import React, { useEffect, useRef } from 'react';
import { SLH_DSA_HIGH_COMPUTE_NOTICE, isHighComputeSlhDsa } from '@shared/slhDsa';
import {
    COMPOSITE_CA_WARNING, COMPOSITE_FAMILY, COMPOSITE_HIGH_COMPUTE_NOTICE, COMPOSITE_WHAT_IT_IS,
    compositeDetail, isHighComputeComposite,
} from '@shared/compositeMlDsa';
import { POST_QUANTUM_ENROLLMENT_WARNING, POST_QUANTUM_ROOT_CONSOLE_WARNING, defaultKeyFamilyOf } from '@shared/keyFamily';
import {
    ROOT_KEY_VARIANTS as keySizeOptions, defaultRootKeyVariant, rootKeyVariantLabel, rootKeyVariantOptionLabel, type KeyAlgorithm,
} from './rootKey';
import type { RootCaData } from './RootCaConfig';
import {
    ISSUING_CA_CREATE_LABEL, ISSUING_CA_DEFAULT_VALIDITY_YEARS, ISSUING_CA_PURPOSE, ISSUING_CA_SKIPPED_NOTICE,
    caLabelFor, issuingCaKeyChoices, issuingCaProblems, issuingCaShowsConsoleWarning, issuingCaSizeWarning, validityClampNotice,
    type IssuingCaData,
} from './issuingCa';

export type { IssuingCaData } from './issuingCa';

interface IssuingCaConfigProps {
    data: IssuingCaData;
    rootCa: RootCaData;
    orgName: string;
    onChange: (data: IssuingCaData) => void;
}

const inputClass = 'w-full px-3 py-2 bg-raised border rounded text-ink placeholder-ink-faint focus:outline-none focus:ring-2 focus:ring-accent focus:border-transparent';

/// <summary>
/// The Issuing CA step: an intermediate CA under the root that signs the console's certificate and
/// is the default CA for enrollment. Laid out as the root step's key section; cleared, nothing is made.
/// </summary>
const IssuingCaConfig: React.FC<IssuingCaConfigProps> = ({ data, rootCa, orgName, onChange }) => {
    const nameRef = useRef<HTMLInputElement>(null);
    const createRef = useRef<HTMLInputElement>(null);
    // Focus once on arrival, not on every tick of the box, so toggling it keeps focus where it is.
    useEffect(() => {
        (data.create ? nameRef.current : createRef.current)?.focus();
    }, []);

    const problems = issuingCaProblems(data, rootCa);
    const label = caLabelFor(data.commonName.trim());
    const defaultFamily = defaultKeyFamilyOf(rootCa.defaultKeyFamily);
    const clamp = validityClampNotice(data.validityYears, rootCa.validityYears);
    const sizeWarning = issuingCaSizeWarning(data.keyAlgorithm);

    const chooseFamily = (alg: KeyAlgorithm) =>
        onChange({ ...data, keyAlgorithm: alg, keySize: keySizeOptions[alg].length > 0 ? defaultRootKeyVariant(alg) : '', keyChosen: true });

    // The subject copies O, OU, L, ST and C from the root.
    const dnParts: string[] = [];
    if (data.commonName.trim()) dnParts.push(`CN=${data.commonName.trim()}`);
    if (orgName.trim()) dnParts.push(`O=${orgName.trim()}`);
    if (rootCa.organizationalUnit.trim()) dnParts.push(`OU=${rootCa.organizationalUnit.trim()}`);
    if (rootCa.locality.trim()) dnParts.push(`L=${rootCa.locality.trim()}`);
    if (rootCa.state.trim()) dnParts.push(`ST=${rootCa.state.trim()}`);
    if (rootCa.country.trim()) dnParts.push(`C=${rootCa.country.trim()}`);
    const subjectDn = dnParts.join(', ');

    return (
        <div className="space-y-6">
            <div>
                <h2 className="text-2xl font-bold text-ink">Issuing CA</h2>
                <p className="text-ink-muted mt-1">{ISSUING_CA_PURPOSE}</p>
            </div>

            <div>
                <label htmlFor="issuingCaCreate" className="flex items-center gap-2 text-sm font-medium text-ink">
                    <input
                        ref={createRef}
                        id="issuingCaCreate"
                        type="checkbox"
                        checked={data.create}
                        onChange={e => onChange({ ...data, create: e.target.checked })}
                        aria-describedby={data.create ? undefined : 'issuingCaSkippedNotice'}
                        className="h-4 w-4 rounded border-line-strong text-accent focus:ring-accent"
                    />
                    {ISSUING_CA_CREATE_LABEL}
                </label>
                {!data.create && (
                    <p id="issuingCaSkippedNotice" role="note" className="text-sm text-info bg-info-soft border border-info/40 rounded-lg p-4 mt-3">
                        {ISSUING_CA_SKIPPED_NOTICE}
                    </p>
                )}
            </div>

            {data.create && (
                <>
                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                        <div className="md:col-span-2">
                            <label htmlFor="issuingCaCn" className="block text-sm font-medium text-ink mb-1">
                                Common Name <span className="text-crit">*</span>
                            </label>
                            <input
                                ref={nameRef}
                                id="issuingCaCn"
                                type="text"
                                required
                                value={data.commonName}
                                onChange={e => onChange({ ...data, commonName: e.target.value })}
                                placeholder="Example CA R1 S1"
                                aria-invalid={problems.name ? true : undefined}
                                aria-describedby={problems.name ? 'issuingCaCnError' : 'issuingCaCnHint'}
                                className={`${inputClass} ${problems.name ? 'border-crit' : 'border-line-strong'}`}
                            />
                            {problems.name ? (
                                <p id="issuingCaCnError" role="alert" className="text-sm text-crit mt-1">{problems.name}</p>
                            ) : (
                                <p id="issuingCaCnHint" className="text-xs text-ink-muted mt-1">
                                    Its label, <span className="data-mono break-all">{label}</span>, is the path of its CRL and certificate URLs.
                                </p>
                            )}
                        </div>
                    </div>

                    {/* Key configuration */}
                    <div className="border-t border-line pt-6 space-y-4">
                        <h3 className="text-lg font-semibold text-ink">Key Configuration</h3>

                        {issuingCaShowsConsoleWarning(rootCa.keyAlgorithm, data) && (
                            <p id="issuingConsoleCertificateWarning" role="note" className="text-xs text-warn">{POST_QUANTUM_ROOT_CONSOLE_WARNING}</p>
                        )}
                        {issuingCaShowsConsoleWarning(rootCa.keyAlgorithm, data) && (
                            <p id="issuingEnrollmentWarning" role="note" className="text-xs text-warn">{POST_QUANTUM_ENROLLMENT_WARNING}</p>
                        )}

                        <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                            <div>
                                <label htmlFor="issuingCaKeyAlg" className="block text-sm font-medium text-ink mb-1">
                                    Key Algorithm
                                </label>
                                <select
                                    id="issuingCaKeyAlg"
                                    value={data.keyAlgorithm}
                                    onChange={e => chooseFamily(e.target.value as KeyAlgorithm)}
                                    aria-invalid={problems.key ? true : undefined}
                                    aria-describedby={problems.key ? 'issuingCaKeyError' : 'issuingCaKeyHint'}
                                    className={`${inputClass} ${problems.key ? 'border-crit' : 'border-line-strong'}`}
                                >
                                    {issuingCaKeyChoices(defaultFamily, rootCa.pqcOnly, data.keyAlgorithm).map(o => <option key={o.value} value={o.value}>{o.label}</option>)}
                                </select>
                                {problems.key ? (
                                    <p id="issuingCaKeyError" role="alert" className="text-sm text-crit mt-1">{problems.key}</p>
                                ) : (
                                    <p id="issuingCaKeyHint" className="text-xs text-ink-muted mt-1">
                                        {data.keyChosen ? 'Chosen here; changes to the root step no longer change it.' : 'Follows the root step until you change it.'}
                                    </p>
                                )}
                                {data.keyAlgorithm === COMPOSITE_FAMILY && (
                                    <p id="issuingCompositeWarning" role="note" className="text-xs text-warn mt-2">{COMPOSITE_CA_WARNING}</p>
                                )}
                                {sizeWarning && (
                                    <p id="issuingSlhDsaWarning" role="note" className="text-xs text-warn mt-2">{sizeWarning}</p>
                                )}
                            </div>

                            {keySizeOptions[data.keyAlgorithm].length > 0 && (
                                <div>
                                    <label htmlFor="issuingCaKeySize" className="block text-sm font-medium text-ink mb-1">
                                        {rootKeyVariantLabel(data.keyAlgorithm)}
                                    </label>
                                    <select
                                        id="issuingCaKeySize"
                                        value={data.keySize}
                                        onChange={e => onChange({ ...data, keySize: e.target.value, keyChosen: true })}
                                        className={`${inputClass} border-line-strong`}
                                    >
                                        {keySizeOptions[data.keyAlgorithm].map(size => (
                                            <option key={size} value={size}>
                                                {rootKeyVariantOptionLabel(data.keyAlgorithm, size)}
                                            </option>
                                        ))}
                                    </select>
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
                                <label htmlFor="issuingCaValidity" className="block text-sm font-medium text-ink mb-1">
                                    Validity Period (years)
                                </label>
                                <input
                                    id="issuingCaValidity"
                                    type="text"
                                    inputMode="numeric"
                                    value={data.validityYears}
                                    onChange={e => { const v = e.target.value.replace(/\D/g, ''); onChange({ ...data, validityYears: v === '' ? ('' as any) : parseInt(v) }); }}
                                    onBlur={() => { if ((data.validityYears as unknown) === '') onChange({ ...data, validityYears: ISSUING_CA_DEFAULT_VALIDITY_YEARS }); }}
                                    aria-invalid={problems.validity ? true : undefined}
                                    aria-describedby={problems.validity ? 'issuingCaValidityError' : clamp ? 'issuingCaValidityClamp' : undefined}
                                    className={`${inputClass} ${problems.validity ? 'border-crit' : 'border-line-strong'}`}
                                />
                                {problems.validity ? (
                                    <p id="issuingCaValidityError" role="alert" className="text-sm text-crit mt-1">{problems.validity}</p>
                                ) : clamp && (
                                    <p id="issuingCaValidityClamp" role="note" className="text-xs text-info mt-1">{clamp}</p>
                                )}
                            </div>
                        </div>
                    </div>

                    {subjectDn && (
                        <div className="bg-info-soft border border-info/40 rounded-lg p-4">
                            <p className="text-xs font-medium text-accent-ink uppercase tracking-wide mb-1">Subject DN Preview</p>
                            <p className="text-ink data-mono break-all">{subjectDn}</p>
                        </div>
                    )}
                </>
            )}
        </div>
    );
};

export default IssuingCaConfig;
