import { useEffect, useState } from 'react';

/**
 * The value as it stood once it stopped changing for `delayMs`: what a find box typed into sends
 * to the server, so each keystroke is not a request.
 */
export function useDebouncedValue<T>(value: T, delayMs = 400): T {
    const [settled, setSettled] = useState(value);
    useEffect(() => {
        const timer = setTimeout(() => setSettled(value), delayMs);
        return () => clearTimeout(timer);
    }, [value, delayMs]);
    return settled;
}
