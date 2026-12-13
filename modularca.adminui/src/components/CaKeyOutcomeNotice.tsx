import React from 'react';
import { Link } from 'react-router-dom';
import { CEREMONIES_PATH, ceremonyPath } from '../pages/ceremonyLinks';
import type { CaKeyOutcome } from '../pages/caKeys';

/// <summary>
/// The answer to an action of the Keys or Cross-certificates panel of a CA: the ceremony it
/// opened (a notice linking to it), what it did, or what it did with after-steps left unfinished.
/// </summary>
const CaKeyOutcomeNotice: React.FC<{ outcome: CaKeyOutcome | null }> = ({ outcome }) => {
    if (!outcome) return null;
    if (outcome.tone === 'ceremony') {
        return (
            <div className="rounded border border-info/40 bg-info-soft p-3 max-w-3xl">
                <p className="text-xs text-info">
                    {outcome.message}{' '}
                    <Link to={outcome.ceremonyId ? ceremonyPath(outcome.ceremonyId) : CEREMONIES_PATH} className="underline">
                        {outcome.ceremonyId ? 'Open the ceremony' : 'Open Key Ceremonies'}
                    </Link>
                </p>
            </div>
        );
    }
    if (outcome.tone === 'incomplete') {
        return (
            <div className="rounded border border-warn/40 bg-warn-soft p-3 max-w-3xl space-y-1">
                {outcome.message && <p className="text-xs text-warn">{outcome.message}</p>}
                <p className="text-xs text-warn">Not finished yet:</p>
                <ul className="list-disc pl-5 text-xs text-warn">
                    {outcome.incomplete.map((line) => <li key={line}>{line}</li>)}
                </ul>
            </div>
        );
    }
    return <p className="rounded border border-ok/40 bg-ok-soft p-3 text-xs text-ok max-w-3xl">{outcome.message}</p>;
};

export default CaKeyOutcomeNotice;
