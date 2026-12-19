/*
 * System Health's cards as the Synergy layout (shared/common/src/cardLayout.ts) sees them. Data
 * only, so the web tests can plan the page at any width without a browser.
 */
import type { CardSpec } from '@shared/cardLayout';
import type { HealthCardId } from './systemHealthModel';

/**
 * The width, in px, each medium card asks for.
 * - status: "Application" and "ModularCA v0.4.7-dev.1.13 (de652c65)", the label column of a
 *   detail field and padding.
 * - activity: five count tiles of 80 px with their gaps ("2,345" at 24px, "OCSP"), and padding.
 */
export const HEALTH_ASKS = { status: 440, activity: 480 } as const;

/** A System Health card: its spec for the engine and its height estimate. */
export interface HealthCard extends CardSpec {
    height: number;
}

/** What decides System Health's cards. */
export interface HealthLayoutFacts {
    /** Instance mode restricts something or cannot be read: it stays at the top. */
    modeTop: boolean;
    /** The cards with something to say, in their own order; each is static, full width, under the attention list. */
    findings: readonly HealthCardId[];
    /** Some cards have nothing to say and fold into the Healthy row. */
    healthy: boolean;
}

/** The card id of a finding card. */
export const findingCardId = (id: HealthCardId): string => `finding-${id}`;

/**
 * System Health's cards, in listed order. Static at the top, full width: the attention list, the
 * instance mode while it restricts anything, each card that has something to say, and the Healthy
 * row. Medium: System Status and Protocol Activity. Static at the bottom: the instance mode
 * otherwise. The mode is static and not a medium card because "Change mode" opens it by several
 * hundred pixels; at the bottom it grows without moving another card.
 */
export function systemHealthCards(facts: HealthLayoutFacts): HealthCard[] {
    return [
        { id: 'attention', ask: 0, static: 'top', height: 90 },
        ...(facts.modeTop ? [{ id: 'mode', ask: 0, static: 'top' as const, height: 120 }] : []),
        ...facts.findings.map((id): HealthCard => ({ id: findingCardId(id), ask: 0, static: 'top', height: 160 })),
        ...(facts.healthy ? [{ id: 'healthy', ask: 0, static: 'top' as const, height: 42 }] : []),
        { id: 'status', ask: HEALTH_ASKS.status, height: 150 },
        { id: 'activity', ask: HEALTH_ASKS.activity, height: 150 },
        ...(facts.modeTop ? [] : [{ id: 'mode', ask: 0, static: 'bottom' as const, height: 120 }]),
    ];
}
