import { useEffect, useState } from 'react';
import { runningVersion, subscribeRunningVersion, type RunningVersion } from './runningVersion';

/** The running version read for this session, or null until the shell has read it (or when it cannot). */
export function useRunningVersion(): RunningVersion | null {
    const [v, setV] = useState<RunningVersion | null>(runningVersion());
    useEffect(() => subscribeRunningVersion(setV), []);
    return v;
}
