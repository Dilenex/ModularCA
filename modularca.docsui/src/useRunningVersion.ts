import { useEffect, useState } from 'react';
import { runningVersion, subscribeRunningVersion, type RunningVersion } from './runningVersion';

/** The running version read for this session, or null until the shell has read it (or when it cannot). */
export function useRunningVersion(): RunningVersion | null {
    const [v, setV] = useState<RunningVersion | null>(runningVersion());
    // Subscribed after the first render: a version read in between would be missed without the re-read here.
    useEffect(() => { setV(runningVersion()); return subscribeRunningVersion(setV); }, []);
    return v;
}
