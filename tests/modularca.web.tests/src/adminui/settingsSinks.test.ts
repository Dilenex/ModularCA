import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
    type LogSinkState, METRICS_HINT, SINK_FLAGS, SYSLOG_FACILITIES, eventLogLine, eventLogSummary, featureFlagLine, flagChange, metricsLine, syslogBody,
    syslogLine, syslogProblem, syslogSummary, syslogTarget,
} from '@adminui/pages/settingsSinks';

/**
 * What the Settings page says of syslog forwarding, the Windows Event Log and the metrics
 * endpoint, and what their Saves send. The switches are the startup feature flags; the truth of
 * what is sent comes from the node's report at its start (logSinks).
 */

const state = (over: Partial<LogSinkState> = {}): LogSinkState => ({
    known: true, syslogFlagEnabled: true, syslogSending: false, syslogTarget: null,
    eventLogFlagEnabled: true, eventLogSupported: false, eventLogWriting: false, metricsServing: true, ...over,
});

describe('syslog forwarding', () => {
    it('says in amber that nothing is sent while the switch is on and no host is set', () => {
        const line = syslogLine(true, { host: '' }, state());
        expect(line.tone).toBe('warn');
        expect(line.text).toMatch(/^Nothing is sent: the switch is on, but no syslog host was set/);
        expect(syslogLine(true, { host: '' }, null)).toEqual({ text: 'Nothing is sent: no syslog host is set.', tone: 'warn' });
    });

    it('names where records go while they are sent', () => {
        const sending = state({ syslogSending: true, syslogTarget: 'siem.example.com:514 (UDP)' });
        expect(syslogLine(true, { host: 'siem.example.com', port: 514, protocol: 'udp' }, sending))
            .toEqual({ text: 'Sending to siem.example.com:514 (UDP) since this node started.', tone: 'muted' });
    });

    it('says a saved change waits for the next start', () => {
        expect(syslogLine(true, { host: 'new.example.com', port: 514 }, state()).text).toMatch(/Saved changes take effect when the node next starts\.$/);
        expect(syslogLine(false, { host: '' }, state()).text).toMatch(/next starts/);
        const sending = state({ syslogSending: true, syslogTarget: 'a.example.com:514 (UDP)' });
        expect(syslogLine(true, { host: 'b.example.com', port: 514 }, sending).text).toMatch(/next starts/);
        expect(syslogLine(true, { host: 'a.example.com', port: 514 }, sending).text).not.toMatch(/next starts/);
    });

    it('writes the target as the server does', () => {
        expect(syslogTarget({ host: ' siem ', port: 6514, protocol: 'tcp' })).toBe('siem:6514 (TCP)');
        expect(syslogTarget({ host: 'siem' })).toBe('siem:514 (UDP)');
        expect(syslogTarget({ host: '  ' })).toBeNull();
    });

    it('sends only the fields changed, trimmed', () => {
        const stored = { host: '', port: 514, protocol: 'UDP', appName: 'ModularCA', facility: 'Local0' };
        expect(syslogBody(stored, stored)).toEqual({});
        expect(syslogBody({ ...stored, host: ' siem.example.com ', port: 6514 }, stored)).toEqual({ host: 'siem.example.com', port: 6514 });
    });

    it('blocks what the server refuses', () => {
        const ok = { host: 'siem.example.com', port: 514, appName: 'ModularCA' };
        expect(syslogProblem(ok)).toBeNull();
        expect(syslogProblem({ ...ok, host: '' })).toBeNull();
        expect(syslogProblem({ ...ok, host: 'fd00::5' })).toBeNull();
        expect(syslogProblem({ ...ok, host: 'udp://siem' })).toMatch(/host/);
        expect(syslogProblem({ ...ok, host: 'siem:514' })).toMatch(/host/);
        expect(syslogProblem({ ...ok, port: 0 })).toMatch(/port/);
        expect(syslogProblem({ ...ok, port: '' })).toMatch(/port/);
        expect(syslogProblem({ ...ok, appName: 'Modular CA' })).toMatch(/app name/);
    });

    it('offers the facilities the server accepts', () => {
        const server = readFileSync(resolve(__dirname, '../../../../ModularCA.Shared/Models/Config/SyslogUpdateRequest.cs'), 'utf8');
        for (const facility of SYSLOG_FACILITIES) expect(server).toContain(`"${facility}"`);
        expect(SYSLOG_FACILITIES).toHaveLength(24);
    });
});

describe('the Windows Event Log', () => {
    it('says nothing is written on a node that is not Windows', () => {
        expect(eventLogLine(true, state(), 'Application').text).toMatch(/^This node does not run on Windows, so nothing is written/);
    });

    it('names the log while it is written, and a waiting change', () => {
        const windows = state({ eventLogSupported: true, eventLogWriting: true });
        expect(eventLogLine(true, windows, 'Application').text).toBe('Writing to the Application log since this node started.');
        expect(eventLogLine(false, windows, 'Application').text).toMatch(/next starts/);
        expect(eventLogLine(false, state({ eventLogSupported: true, eventLogFlagEnabled: false }), null).text).toBe('Off: nothing is written.');
    });
});

describe('the card headers', () => {
    it('say in a few words what is sent', () => {
        expect(syslogSummary(true, { host: '' }, state())).toBe('Nothing sent: no host');
        expect(syslogSummary(true, {}, state({ syslogSending: true, syslogTarget: 's:514 (UDP)' }))).toBe('Sending to s:514 (UDP)');
        expect(syslogSummary(false, { host: 's' }, null)).toBe('Off');
        expect(eventLogSummary(true, state())).toBe('Not Windows: nothing written');
        expect(eventLogSummary(true, state({ eventLogSupported: true, eventLogWriting: true }))).toBe('Writing');
        expect(eventLogSummary(null, null)).toBe('Windows only');
    });
});

describe('the metrics endpoint', () => {
    it('says who can scrape, as the endpoint enforces it', () => {
        expect(METRICS_HINT).toMatch(/SystemAuditor/);
        expect(METRICS_HINT).not.toMatch(/Anyone who can reach the port/);
    });

    it('says whether it serves since the start, and a waiting change', () => {
        expect(metricsLine(true, '/metrics', state()).text).toBe('Serving at /metrics since this node started.');
        expect(metricsLine(false, '/metrics', state()).text).toMatch(/next starts/);
        expect(metricsLine(false, '/m', state({ metricsServing: false })).text).toBe('Off: /m answers 503 to every scraper.');
    });
});

describe('a startup flag on a card', () => {
    it('is sent only when it changed and could be read', () => {
        expect(flagChange(SINK_FLAGS.metrics, false, true)).toEqual({ name: 'Metrics.Enabled', enabled: false });
        expect(flagChange(SINK_FLAGS.metrics, true, true)).toBeNull();
        expect(flagChange(SINK_FLAGS.metrics, null, true)).toBeNull();
        expect(flagChange(SINK_FLAGS.metrics, true, null)).toBeNull();
    });

    it('adds a line to its Features tab row, and to no other row', () => {
        const config = { logSinks: state(), logging: { syslog: { host: '' } }, metrics: { path: '/metrics' } };
        expect(featureFlagLine('Syslog.Enabled', true, config)?.tone).toBe('warn');
        expect(featureFlagLine('EventLog.Enabled', true, config)?.text).toMatch(/does not run on Windows/);
        expect(featureFlagLine('Metrics.Enabled', true, config)?.text).toMatch(/^Serving/);
        expect(featureFlagLine('OCSP.Enabled', true, config)).toBeNull();
        expect(featureFlagLine('Syslog.Enabled', true, null)).toBeNull();
    });
});

describe('the page source', () => {
    const page = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/pages/Settings.tsx'), 'utf8');
    const fields = readFileSync(resolve(__dirname, '../../../../modularca.adminui/src/components/SettingsFields.tsx'), 'utf8');

    it('switches metrics through the feature flag, not a config field nothing reads', () => {
        expect(page).not.toMatch(/metrics\.enabled|update\('metrics', 'enabled'/);
        expect(page).toMatch(/flagSwitch\(SINK_FLAGS\.metrics/);
        expect(page).toMatch(/StepUpOps\.UpdateFeatureFlag, change\.name/);
    });

    it('puts every switch beside its label, packed left, through the shared Switch', () => {
        expect(fields).not.toMatch(/justify-between/);
        expect(page).not.toMatch(/role="switch"/);
        expect(page).toMatch(/<Switch checked=\{!!f\.enabled\}/);
    });

    it('lists the named keys before the shared key on both integration cards', () => {
        for (const [panel, key] of [['integration="integration"', 'integrationApi.apiKey'], ['integration="cert-manager"', 'certManager.apiKey']]) {
            expect(page.indexOf(panel), panel).toBeGreaterThan(0);
            expect(page.indexOf(panel), panel).toBeLessThan(page.indexOf(`path="${key}"`));
        }
    });
});
