import React from 'react';
import CopyButton from './CopyButton';

/** A labeled address, such as a CRL distribution point, with a Copy button. */
const CopyAddress: React.FC<{ label: string; url: string }> = ({ label, url }) => (
    <div className="text-xs min-w-0">
        <span className="text-ink-muted">{label}</span>
        <div className="mt-0.5 flex items-start gap-2 min-w-0">
            <code className="font-mono text-ink break-all select-all min-w-0">{url}</code>
            <CopyButton text={url} label={label} />
        </div>
    </div>
);

export default CopyAddress;
