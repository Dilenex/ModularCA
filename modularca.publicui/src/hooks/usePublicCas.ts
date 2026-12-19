import { useEffect, useState } from 'react';
import { apiGet } from '../api/client';
import { caList, type PublicCa } from '../pages/publicCa';

let pending: Promise<PublicCa[]> | null = null;

/** The anonymous CA list, read once per page load and shared by every caller; a failure is retried on the next call. */
export function loadPublicCas(): Promise<PublicCa[]> {
    if (!pending) {
        pending = apiGet<unknown>('/api/v1/public/ca').then(caList);
        pending.catch(() => { pending = null; });
    }
    return pending;
}

/** The anonymous CA list for a component, with its loading state and error message. */
export function usePublicCas(): { cas: PublicCa[]; loading: boolean; error: string | null } {
    const [cas, setCas] = useState<PublicCa[]>([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState<string | null>(null);
    useEffect(() => {
        let live = true;
        loadPublicCas()
            .then((list) => { if (live) setCas(list); })
            .catch((err: Error) => { if (live) setError(err.message); })
            .finally(() => { if (live) setLoading(false); });
        return () => { live = false; };
    }, []);
    return { cas, loading, error };
}
