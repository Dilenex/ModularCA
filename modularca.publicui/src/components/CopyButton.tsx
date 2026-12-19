import React, { useState } from 'react';
import { copyText } from '@shared/clipboard';

/** A small outlined Copy button that puts `text` on the clipboard and says "Copied" for a moment. */
const CopyButton: React.FC<{ text: string; label: string }> = ({ text, label }) => {
    const [copied, setCopied] = useState(false);
    const copy = async () => {
        if (await copyText(text)) {
            setCopied(true);
            window.setTimeout(() => setCopied(false), 1500);
        }
    };
    return (
        <button
            type="button"
            onClick={copy}
            aria-label={`Copy ${label}`}
            className="tap-target shrink-0 px-1.5 py-0.5 text-xs rounded border border-line bg-raised text-ink hover:bg-hover transition-colors"
        >
            {copied ? 'Copied' : 'Copy'}
        </button>
    );
};

export default CopyButton;
