import React from 'react';
import { colonHexPairs } from '../hexPairs';

/**
 * A value as shown, with a colon-separated hex value (a fingerprint) allowed to wrap only after a
 * colon, so no byte pair is split across lines. Any other value is returned as it is. Copying the
 * text copies the value unchanged.
 */
export function breakBetweenPairs(value: React.ReactNode): React.ReactNode {
    if (typeof value !== 'string') return value;
    const pairs = colonHexPairs(value);
    if (!pairs) return value;
    return (
        <span className="break-normal">
            {pairs.map((pair, i) => <React.Fragment key={i}>{i > 0 && <>:<wbr /></>}{pair}</React.Fragment>)}
        </span>
    );
}
