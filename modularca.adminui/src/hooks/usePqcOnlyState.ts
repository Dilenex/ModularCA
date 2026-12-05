import { useCallback, useEffect, useState } from 'react';
import type { PqcOnlyState } from '@shared/generated';
import { apiGet } from '../api/client';
import { PQC_ONLY_PATH } from '../pages/pqcOnly';

/**
 * The PQC Only state the caller may see (GET /api/v1/admin/pqc-only), read once per mount. Null
 * until it answers, and stays null when it is refused or fails: the pages then say nothing about
 * the mode, and the server still refuses what the mode refuses.
 */
export function usePqcOnlyState(): { state: PqcOnlyState | null; reload: () => void } {
    const [state, setState] = useState<PqcOnlyState | null>(null);
    const [tick, setTick] = useState(0);
    useEffect(() => {
        let cancelled = false;
        apiGet<PqcOnlyState>(PQC_ONLY_PATH, { toast: false })
            .then((s) => { if (!cancelled) setState(s); })
            .catch(() => { if (!cancelled) setState(null); });
        return () => { cancelled = true; };
    }, [tick]);
    const reload = useCallback(() => setTick((t) => t + 1), []);
    return { state, reload };
}

/** What the PQC Only notices need of a CA: its ids, space, key and parent. */
export interface PqcCaRow {
    id: string;
    certificateId?: string | null;
    name?: string;
    spaceId?: string | null;
    keyAlgorithm?: string | null;
    parentCaId?: string | null;
    parentHidden?: boolean;
}

/**
 * The CAs the caller may see, flattened from GET /api/v1/admin/authorities/hierarchy, which names
 * each CA's space and key (the plain list does not). Empty until it answers or when it fails.
 */
export function usePqcCaRows(): PqcCaRow[] {
    const [rows, setRows] = useState<PqcCaRow[]>([]);
    useEffect(() => {
        let cancelled = false;
        apiGet<any>('/api/v1/admin/authorities/hierarchy', { toast: false })
            .then((data) => {
                if (cancelled) return;
                const out: PqcCaRow[] = [];
                const walk = (list: any[]) => {
                    for (const ca of list ?? []) {
                        out.push(ca);
                        if (Array.isArray(ca.children)) walk(ca.children);
                    }
                };
                walk(Array.isArray(data) ? data : (data?.items || data?.authorities || []));
                setRows(out);
            })
            .catch(() => { if (!cancelled) setRows([]); });
        return () => { cancelled = true; };
    }, []);
    return rows;
}
