import React, { useState, useEffect } from 'react';
import { apiGet } from '../api/client';
import { useToast } from '../context/ToastContext';
import { Chevron } from '@shared/components/Chevron';
import { algorithmDisplay, isCompositeMlDsa } from '@shared/compositeMlDsa';

function formatDate(d: string | null) {
    if (!d) return '-';
    return new Date(d).toLocaleDateString('en-US', { year: 'numeric', month: 'short', day: 'numeric' });
}

/**
 * The certificate's SHA-256 fingerprint as the API sends it (64 hex digits), or null when it
 * is absent or malformed, so the page never shows a value that could not be a fingerprint.
 */
function sha256Fingerprint(value: unknown): string | null {
    return typeof value === 'string' && /^[0-9A-Fa-f]{64}$/.test(value) ? value.toUpperCase() : null;
}

/** AB:CD:... grouping, the form openssl and browsers print, so it can be compared by eye. */
function colonised(hex: string): string {
    return hex.match(/.{2}/g)?.join(':') ?? hex;
}

function extractCn(subjectDn: string | null | undefined): string | null {
    if (!subjectDn) return null;
    for (const part of subjectDn.split(',')) {
        const trimmed = part.trim();
        if (trimmed.toUpperCase().startsWith('CN=')) return trimmed.substring(3).trim();
    }
    return null;
}

// Pull the filename from a Content-Disposition header so the portal saves files
// under the same formal CN-based name the server sends (e.g. "Test-Root-CA.cer"),
// matching the direct/AIA download URLs. Falls back to the supplied default.
function filenameFromContentDisposition(header: string | null, fallback: string): string {
    if (!header) return fallback;
    // Prefer RFC 5987 filename*=UTF-8''… (handles non-ASCII), then plain filename=.
    const star = header.match(/filename\*=(?:UTF-8'')?([^;]+)/i);
    if (star) {
        try { return decodeURIComponent(star[1].trim().replace(/^"|"$/g, '')); } catch { /* fall through */ }
    }
    const plain = header.match(/filename="?([^";]+)"?/i);
    return plain ? plain[1].trim() : fallback;
}

/** Roots first, since a root is what gets installed; the server's order otherwise. */
function rootsFirst(cas: any[]): any[] {
    return [...cas].sort((a, b) => Number(b?.isRoot === true) - Number(a?.isRoot === true));
}

const CaCertificates: React.FC = () => {
    const { showToast } = useToast();
    const [cas, setCas] = useState<any[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    const [expanded, setExpanded] = useState<string | null>(null);

    useEffect(() => {
        apiGet<any>('/api/v1/public/ca')
            .then((data) => setCas(rootsFirst(Array.isArray(data) ? data : (data.items || []))))
            .catch((err) => setError(err.message))
            .finally(() => setLoading(false));
    }, []);

    return (
        <div className="space-y-6">
            <div>
                <h1 className="text-xl font-semibold text-ink">CA Certificates</h1>
                <p className="text-sm text-ink-muted mt-1">Install and trust the root CA certificate on the devices that will use certificates from this server. Intermediate CA certificates, where listed, are for building chains: clients need not install them, but a server using a certificate from one must send it with its own.</p>
            </div>

            {loading && <p className="text-sm text-ink-muted">Loading...</p>}
            {error && <p className="text-sm text-crit">{error}</p>}

            <div className="space-y-3">
                {cas.map((ca) => {
                    const id = ca.serialNumber || ca.serial || ca.id;
                    const friendlyName = ca.label || ca.name || extractCn(ca.subjectDN) || id;
                    const isExpanded = expanded === id;
                    const fingerprint = sha256Fingerprint(ca.sha256Fingerprint);
                    return (
                        <div key={id} className="bg-raised border border-line rounded-lg overflow-hidden">
                            <button
                                type="button"
                                onClick={() => setExpanded(isExpanded ? null : id)}
                                aria-expanded={isExpanded}
                                className="w-full px-4 sm:px-5 py-4 flex items-center justify-between gap-3 text-left hover:bg-hover bg-sunken transition-colors"
                            >
                                <div className="min-w-0 [overflow-wrap:anywhere]">
                                    <h3 className="text-sm font-semibold text-ink">
                                        {ca.subjectDN || ca.name}
                                        {typeof ca.isRoot === 'boolean' && (
                                            <span className="ml-2 px-2 py-0.5 text-[11px] font-normal rounded bg-sunken text-ink-muted border border-line-strong whitespace-nowrap">
                                                {ca.isRoot ? 'Root CA' : 'Intermediate CA'}
                                            </span>
                                        )}
                                    </h3>
                                    <p className="text-xs text-ink-muted mt-1">
                                        Serial: <span className="font-mono break-all">{id}</span>
                                        {ca.notAfter && <> &middot; Valid until {formatDate(ca.notAfter)}</>}
                                    </p>
                                </div>
                                <Chevron open={isExpanded} className="w-2.5 h-2.5 text-ink-muted" />
                            </button>
                            {isExpanded && (
                                <div className="px-5 pb-4 border-t border-line pt-3 space-y-3">
                                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-xs [overflow-wrap:anywhere]">
                                        <div><span className="text-ink-muted">Issuer:</span> <span className="text-ink">{ca.issuerDN || ca.issuer || '-'}</span></div>
                                        <div><span className="text-ink-muted">Not Before:</span> <span className="text-ink">{formatDate(ca.notBefore)}</span></div>
                                        <div><span className="text-ink-muted">Not After:</span> <span className="text-ink">{formatDate(ca.notAfter)}</span></div>
                                        <div><span className="text-ink-muted">Algorithm:</span> <span className="text-ink">{isCompositeMlDsa(ca.keyAlgorithm) ? `${algorithmDisplay(ca.keyAlgorithm)}, experimental` : [ca.keyAlgorithm, ca.keySize].filter(Boolean).join(' ') || ca.signatureAlgorithm || '-'}</span></div>
                                    </div>
                                    <div className="bg-ground border border-line rounded p-3 space-y-1">
                                        <span className="text-xs font-semibold text-ink">SHA-256 fingerprint</span>
                                        {fingerprint ? (
                                            <code className="block data-mono text-ink break-all select-all">{colonised(fingerprint)}</code>
                                        ) : (
                                            <span className="block text-xs text-ink-muted">The server did not include a fingerprint for this certificate.</span>
                                        )}
                                        <p className="text-[11px] text-ink-muted">
                                            Compare this with the value the CA's administrator published through another channel before trusting the download. Run <code className="font-mono">openssl x509 -noout -fingerprint -sha256 -in file.pem</code> on the file to check it matches.
                                        </p>
                                    </div>
                                    <div className="flex flex-wrap gap-2">
                                        <button
                                            onClick={async () => {
                                                try {
                                                    const resp = await fetch(`/api/v1/public/ca/${id}`, { headers: { Accept: 'application/x-pem-file' } });
                                                    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
                                                    const pem = await resp.text();
                                                    const a = document.createElement('a');
                                                    a.href = URL.createObjectURL(new Blob([pem], { type: 'application/x-pem-file' }));
                                                    a.download = filenameFromContentDisposition(resp.headers.get('Content-Disposition'), `${friendlyName}.pem`);
                                                    a.click();
                                                } catch { showToast('error', 'Download failed'); }
                                            }}
                                            className="px-3 py-1.5 text-xs bg-accent text-on-accent rounded hover:bg-accent-hover transition-colors"
                                        >
                                            Download PEM
                                        </button>
                                        <button
                                            onClick={async () => {
                                                try {
                                                    const resp = await fetch(`/api/v1/public/ca/${id}`, { headers: { Accept: 'application/pkix-cert' } });
                                                    if (!resp.ok) throw new Error(`HTTP ${resp.status}`);
                                                    const blob = await resp.blob();
                                                    const a = document.createElement('a');
                                                    a.href = URL.createObjectURL(blob);
                                                    a.download = filenameFromContentDisposition(resp.headers.get('Content-Disposition'), `${friendlyName}.cer`);
                                                    a.click();
                                                } catch { showToast('error', 'Download failed'); }
                                            }}
                                            className="px-3 py-1.5 text-xs bg-sunken text-ink rounded hover:bg-hover transition-colors"
                                        >
                                            Download DER
                                        </button>
                                    </div>
                                    {ca.isRoot === false ? (
                                        <p className="text-xs text-ink-muted">
                                            An intermediate CA: clients use it to build chains up to the root and need not install it.
                                            A server using a certificate from this CA must send this certificate with its own, usually from a PEM chain file.
                                        </p>
                                    ) : (
                                        <p className="text-xs text-ink-muted">
                                            Which file: Windows, iPhone, iPad and Android install the DER file (.cer).
                                            Most Linux tools and servers expect the PEM file.
                                        </p>
                                    )}
                                </div>
                            )}
                        </div>
                    );
                })}
            </div>

            {!loading && !error && cas.length === 0 && (
                <p className="text-sm text-ink-muted text-center py-8">No CA certificates available.</p>
            )}
        </div>
    );
};

export default CaCertificates;
