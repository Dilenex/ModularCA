import { useEffect, useRef, useState, useSyncExternalStore } from 'react';
import type { AuthClient } from '../api/AuthClientContext';
import { IDLE_WARNING_ATTRIBUTE } from '../api/activity';

/**
 * The one-minute warning before the idle sign-out, driven by the client's idle timer
 * (`client.idle`). Mount once per app, at the root; it renders nothing until the timer enters its
 * warning phase, and nothing on the sign-in pages, where no timer runs.
 *
 * An alert dialog: focus moves to "Stay signed in" and stays within the dialog until it closes,
 * then returns where it was. The message is announced once when it opens; the live countdown is
 * hidden from assistive technology so it is not read out every second. "Stay signed in", or
 * Escape, keeps the session only from a real user event. Input inside the dialog is not counted by
 * the activity recorder (the attribute below), so moving between the buttons does not close it;
 * input anywhere else keeps the session and closes it, in every tab. When a lower idle timeout
 * reaches the tab with less than a minute left, it opens for the time that remains, so the
 * message names no fixed span.
 */
export default function IdleWarning({ client }: { client: AuthClient }) {
    const state = useSyncExternalStore(client.idle.subscribe, client.idle.state, client.idle.state);
    const open = state.phase === 'warning' && state.deadline !== null;
    const [now, setNow] = useState(() => Date.now());
    const stayRef = useRef<HTMLButtonElement>(null);
    const signOutRef = useRef<HTMLButtonElement>(null);

    useEffect(() => {
        if (!open) return;
        const previous = document.activeElement as HTMLElement | null;
        stayRef.current?.focus();
        setNow(Date.now());
        const tick = setInterval(() => setNow(Date.now()), 1000);
        return () => {
            clearInterval(tick);
            previous?.focus?.();
        };
    }, [open]);

    if (!open) return null;
    const seconds = Math.max(0, Math.ceil((state.deadline! - now) / 1000));

    const onKeyDown = (e: React.KeyboardEvent) => {
        if (e.key === 'Escape') {
            e.preventDefault();
            client.idle.staySignedIn(e.nativeEvent);
            return;
        }
        if (e.key !== 'Tab') return;
        const first = stayRef.current;
        const last = signOutRef.current;
        if (!first || !last) return;
        if (e.shiftKey && document.activeElement === first) {
            e.preventDefault();
            last.focus();
        } else if (!e.shiftKey && document.activeElement === last) {
            e.preventDefault();
            first.focus();
        }
    };

    return (
        <div className="fixed inset-0 z-[95] flex items-center justify-center">
            <div className="absolute inset-0 bg-scrim backdrop-blur-sm" aria-hidden="true" />
            <div
                className="dialog-panel relative bg-raised border border-line rounded-lg shadow-xl w-full max-w-md mx-4 p-5 sm:p-6 space-y-4"
                {...{ [IDLE_WARNING_ATTRIBUTE]: '' }}
                role="alertdialog"
                aria-modal="true"
                aria-labelledby="idle-warning-title"
                aria-describedby="idle-warning-text"
                onKeyDown={onKeyDown}
            >
                <h3 id="idle-warning-title" className="text-lg font-semibold text-ink">Idle sign-out</h3>
                <div className="bg-warn-soft border border-warn/40 rounded p-3 text-sm text-warn">
                    <p id="idle-warning-text">
                        You will be signed out in under a minute because there has been no activity. Choose Stay signed in to continue working.
                    </p>
                    <p className="mt-2 font-semibold tabular-nums" aria-hidden="true">{seconds} s</p>
                </div>
                <div className="flex gap-2">
                    <button
                        ref={stayRef}
                        type="button"
                        onClick={(e) => { client.idle.staySignedIn(e.nativeEvent); }}
                        className="py-2 px-4 text-sm font-medium bg-accent text-on-accent rounded hover:bg-accent-hover transition-colors"
                    >
                        Stay signed in
                    </button>
                    <button
                        ref={signOutRef}
                        type="button"
                        onClick={() => { void client.idle.signOutNow(); }}
                        className="py-2 px-4 text-sm font-medium border border-line-strong text-ink rounded hover:bg-hover transition-colors"
                    >
                        Sign out now
                    </button>
                </div>
            </div>
        </div>
    );
}
