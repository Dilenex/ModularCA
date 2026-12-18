import { useCallback, useEffect, useState } from 'react';
import type { CertificateLifecycleSummaryModel, InstanceModeStatus } from '@shared/generated';
import { apiGet, getToken } from '../api/client';
import type { CaCrlRow } from '../pages/crlStatus';
import { INSTANCE_MODE_CHANGED_EVENT } from '../pages/instanceMode';
import { protocolActivityPath, readProtocolActivity } from '../pages/protocolActivity';
import { fetched, type HealthInputs } from '../pages/systemHealthModel';
import type { PasswordPolicyGuidance } from '../pages/tighterDefaults';

/**
 * `/health/ready`, the full readiness answer (the bare `/health` is an anonymous shim with no
 * checks). It needs the bearer token and answers 503 when degraded or unhealthy, so the body of a
 * 503 is read too; any other refusal is a failed read, never a status.
 */
export async function fetchHealthReady(): Promise<any> {
    const token = getToken();
    const res = await fetch('/health/ready', {
        headers: token ? { Authorization: `Bearer ${token}` } : {},
    });
    if (!res.ok && res.status !== 503) throw new Error(`HTTP ${res.status}`);
    return res.json();
}

export interface HealthInputsOptions {
    /** Nothing is read until this is true; then every read starts once. */
    enabled: boolean;
    /** Re-read the readiness answer and the backup status this often, in ms; none when left out. */
    refreshMs?: number;
    /** Toast a failed read as well as returning it (System Health); the Dashboard says it inline only. */
    toast?: boolean;
}

export interface HealthInputsState {
    inputs: HealthInputs;
    /** When the readiness answer last arrived, for the uptime clock. */
    healthAt: number;
    /** Every read has answered or failed. */
    ready: boolean;
    reloadHealth: () => void;
}

const NOT_READ: HealthInputs = {
    health: null, hierarchy: null, sshKeys: null, securityPolicy: null, guidance: null, backups: null,
    crlSchedules: null, features: null, certificates: null, activity: null, mode: null,
};

/**
 * Every read System Health rests on, as `HealthInputs` for `attentionItems`. One set of loads for
 * System Health and the Dashboard, so the two cannot disagree on what they read.
 */
export function useHealthInputs({ enabled, refreshMs, toast = true }: HealthInputsOptions): HealthInputsState {
    const [inputs, setInputs] = useState<HealthInputs>(NOT_READ);
    const [healthAt, setHealthAt] = useState(Date.now());
    const set = useCallback(<K extends keyof HealthInputs>(key: K) => (value: HealthInputs[K]) =>
        setInputs((current) => ({ ...current, [key]: value })), []);

    const reloadHealth = useCallback(() => {
        fetched(fetchHealthReady()).then((h) => { set('health')(h); setHealthAt(Date.now()); });
    }, [set]);
    const loadMode = useCallback(() => {
        fetched(apiGet<InstanceModeStatus>('/api/v1/admin/instance-mode', { toast: false })).then(set('mode'));
    }, [set]);

    useEffect(() => {
        if (!enabled) return;
        const loadBackups = () => fetched(apiGet<any>('/api/v1/admin/backup/dr-status', { toast })).then(set('backups'));
        reloadHealth();
        loadBackups();
        if (!refreshMs) return;
        const interval = setInterval(() => { reloadHealth(); loadBackups(); }, refreshMs);
        return () => clearInterval(interval);
    }, [enabled, refreshMs, toast, reloadHealth, set]);

    useEffect(() => {
        if (!enabled) return;
        loadMode();
        window.addEventListener(INSTANCE_MODE_CHANGED_EVENT, loadMode);
        return () => window.removeEventListener(INSTANCE_MODE_CHANGED_EVENT, loadMode);
    }, [enabled, loadMode]);

    useEffect(() => {
        if (!enabled) return;
        const list = (d: any, ...keys: string[]): any[] => (Array.isArray(d) ? d : keys.map((k) => d?.[k]).find(Array.isArray) ?? []);
        // One read of the CA hierarchy feeds the OCSP, enrollment-protocol and CA key findings.
        fetched(apiGet<any[]>('/api/v1/admin/authorities/hierarchy', { toast }).then((d) => list(d))).then(set('hierarchy'));
        fetched(apiGet<any[]>('/api/v1/admin/ssh/ca-keys', { toast: false }).then((d) => list(d))).then(set('sshKeys'));
        fetched(apiGet<any>('/api/v1/admin/security-policy', { toast: false })).then(set('securityPolicy'));
        fetched(apiGet<PasswordPolicyGuidance>('/api/v1/admin/password-policy/guidance', { toast: false })).then(set('guidance'));
        fetched(apiGet<CaCrlRow[]>('/api/v1/admin/crl-schedules/current', { toast }).then((d) => list(d))).then(set('crlSchedules'));
        fetched(apiGet<any>('/api/v1/admin/features', { toast }).then((d) => list(d, 'items', 'features'))).then(set('features'));
        // The server's counts over every certificate, not the first page of the list endpoint.
        fetched(apiGet<CertificateLifecycleSummaryModel>('/api/v1/admin/certificates/lifecycle-summary', { toast })).then(set('certificates'));
        // A failed load is reported as such, never as a count of zero.
        fetched(apiGet<unknown>(protocolActivityPath(), { toast }).then(readProtocolActivity)).then(set('activity'));
    }, [enabled, toast, set]);

    const ready = Object.values(inputs).every((read) => read !== null);
    return { inputs, healthAt, ready, reloadHealth };
}
