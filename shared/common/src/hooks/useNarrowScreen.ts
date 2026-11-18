import { useSyncExternalStore } from 'react';
import { NARROW_SCREEN_QUERY } from '../narrowScreen';

const subscribe = (onChange: () => void): (() => void) => {
    if (typeof window === 'undefined' || !window.matchMedia) return () => { };
    const list = window.matchMedia(NARROW_SCREEN_QUERY);
    list.addEventListener('change', onChange);
    return () => list.removeEventListener('change', onChange);
};

const snapshot = (): boolean =>
    typeof window !== 'undefined' && !!window.matchMedia && window.matchMedia(NARROW_SCREEN_QUERY).matches;

/**
 * Whether the window is narrow enough for the phone layout (see narrowScreen.ts), kept current as
 * the window is resized or the phone is turned.
 *
 * For a component that renders a different structure on a phone, such as DataTable's cards. Where
 * only the styling differs, use a `max-md:` utility instead and render once.
 */
export function useNarrowScreen(): boolean {
    return useSyncExternalStore(subscribe, snapshot, () => false);
}
