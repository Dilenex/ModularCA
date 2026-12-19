import React, { useState } from 'react';
import { copyText } from '@shared/clipboard';
import { actionButton } from '@shared/components/actionButtons';
import { breakBetweenPairs } from '@shared/components/HexPairs';

/**
 * A value to quote elsewhere, in monospace, with an outlined Copy button after it that says
 * "Copied" for a moment once it has. A colon-separated hex value wraps between its byte pairs.
 * `label` names the value for a screen reader.
 */
export const CopyValue: React.FC<{ text: string; label: string }> = ({ text, label }) => {
    const [copied, setCopied] = useState(false);
    const copy = async (e: React.MouseEvent) => {
        e.stopPropagation();
        if (await copyText(text)) {
            setCopied(true);
            setTimeout(() => setCopied(false), 1500);
        }
    };
    return (
        <span className="flex items-start gap-2 min-w-0">
            <span className="data-mono text-ink min-w-0 [overflow-wrap:anywhere]">{breakBetweenPairs(text)}</span>
            <button type="button" onClick={copy} aria-label={`Copy the ${label}`} className={`${actionButton} shrink-0`}>{copied ? 'Copied' : 'Copy'}</button>
        </span>
    );
};
