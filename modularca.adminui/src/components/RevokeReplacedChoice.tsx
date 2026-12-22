import React from 'react';
import { REVOKE_REPLACED_LABEL, replacedCertificateLine, replacesCertificate, type ReplacingRequest } from '../pages/replacedCertificate';

/**
 * The Issue dialogs' choice for a request that replaces a certificate: the certificate it replaces
 * and whether issuing revokes it. Nothing for any other request.
 */
export const RevokeReplacedChoice: React.FC<{
    request: ReplacingRequest;
    checked: boolean;
    onChange: (checked: boolean) => void;
    disabled?: boolean;
}> = ({ request, checked, onChange, disabled }) => replacesCertificate(request) ? (
    <div className="text-xs space-y-1">
        <label className="flex items-center gap-2 text-ink">
            <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} disabled={disabled} />
            {REVOKE_REPLACED_LABEL}
        </label>
        <p className="text-ink-muted break-all">{replacedCertificateLine(request)}</p>
    </div>
) : null;

export default RevokeReplacedChoice;
