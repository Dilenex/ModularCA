import React from 'react';
import type { FittedKeyUsage } from './keyUsageFit';

/** A profile's fitted key usages, each marked one with an asterisk and its note on hover. */
export const KeyUsageText: React.FC<{ usages: readonly FittedKeyUsage[] }> = ({ usages }) => (
    <>
        {usages.map((u, i) => (
            <React.Fragment key={u.value}>
                {i > 0 && ', '}
                {u.marked ? <span title={u.note} className="cursor-help">{u.label}<span aria-hidden>*</span><span className="sr-only"> ({u.note})</span></span> : u.label}
            </React.Fragment>
        ))}
    </>
);
