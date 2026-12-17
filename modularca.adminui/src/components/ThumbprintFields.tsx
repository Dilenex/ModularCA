import React from 'react';
import { DetailField } from '@shared/components/cards/DetailField';
import { thumbprintRows } from '../pages/listDisplay';

/** A certificate's thumbprints as detail fields, one for each hash, or the stored text when it is not the usual set. */
export const ThumbprintFields: React.FC<{ thumbprints: unknown }> = ({ thumbprints }) => {
    const rows = thumbprintRows(thumbprints);
    if (!rows) return <DetailField label="Thumbprints" value={thumbprints ? String(thumbprints) : null} mono />;
    return <>{rows.map((r) => <DetailField key={r.hash} label={`Thumbprint (${r.hash})`} value={r.value} mono />)}</>;
};
