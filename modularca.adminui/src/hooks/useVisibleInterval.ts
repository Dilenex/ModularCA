import { useEffect, useRef } from 'react';

/// <summary>
/// Calls `callback` every `ms` while the browser tab is visible and `active` is true. A tab that
/// comes back after a missed tick calls it at once.
/// </summary>
export function useVisibleInterval(callback: () => void, ms: number, active = true): void {
    const ref = useRef(callback);
    ref.current = callback;

    useEffect(() => {
        if (!active) return;
        let last = Date.now();
        const fire = () => { last = Date.now(); ref.current(); };
        const id = window.setInterval(() => { if (!document.hidden) fire(); }, ms);
        const onVisibility = () => { if (!document.hidden && Date.now() - last >= ms) fire(); };
        document.addEventListener('visibilitychange', onVisibility);
        return () => {
            window.clearInterval(id);
            document.removeEventListener('visibilitychange', onVisibility);
        };
    }, [ms, active]);
}
