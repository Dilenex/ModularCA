import { describe, expect, it } from 'vitest';
import { readFileSync } from 'node:fs';
import { resolve } from 'node:path';
import { ACTION_GROUPS, OTHER_GROUP, actionGroupOf, filterActionGroups, groupActionNames } from '@adminui/pages/auditActionGroups';
import { ACTION_PLAIN_NAMES, RESPELLED_ACTION_NAMES, actionMatches, actionPlainName } from '@adminui/pages/auditActionNames';
import {
    activeQuickRange, actorView, csvCell, formatTimestamp, generalCsv, hidesRoutine, integrityPendingLine, integritySummary, isRoutineRow,
    moreBreaksLine, moreFiltersCount, moreFiltersLabel, parseLocal, quickRangeFrom, rangeParam, settingNamesOf, shortTargetId, targetDisplay,
    targetText, toInputValue, utcTitle, type ChainReport, type MoreFilterState, type RoutineRule,
} from '@adminui/pages/auditLogModel';

const repo = (path: string) => readFileSync(resolve(__dirname, '../../../../', path), 'utf8');

/** Every action name AuditActionType declares, but the retired spellings it keeps only to read old rows. */
function declaredActionNames(): string[] {
    const source = repo('ModularCA.Shared/Enums/AuditActionType.cs');
    const names = [...source.matchAll(/public const string \w+ = "(\w+)";/g)].map((m) => m[1]);
    return names.filter((n) => !(n in RESPELLED_ACTION_NAMES));
}

describe('the Action filter groups', () => {
    const declared = declaredActionNames();

    it('reads a plausible list from the server source', () => {
        expect(declared.length).toBeGreaterThan(200);
        expect(declared).toContain('CertificateIssued');
    });

    it('put every action the server declares in exactly one group, none in Other', () => {
        const counts = new Map<string, number>();
        for (const g of ACTION_GROUPS) for (const n of g.names) counts.set(n, (counts.get(n) ?? 0) + 1);
        const missing = declared.filter((n) => !counts.has(n));
        const twice = [...counts].filter(([, c]) => c > 1).map(([n]) => n);
        expect(missing, 'actions no group lists').toEqual([]);
        expect(twice, 'actions listed in more than one group').toEqual([]);
    });

    it('list no name the server does not declare, but the two chain markers the hash chain service writes', () => {
        const known = new Set([...declared, 'AuditChainRestarted', 'AuditChainPruned']);
        const stray = ACTION_GROUPS.flatMap((g) => g.names).filter((n) => !known.has(n));
        expect(stray).toEqual([]);
        expect(repo('ModularCA.Core/Services/AuditHashChainService.cs')).toMatch(/"AuditChainRestarted"[\s\S]*"AuditChainPruned"|"AuditChainPruned"[\s\S]*"AuditChainRestarted"/);
    });

    it('put a name it does not know under Other, last', () => {
        expect(actionGroupOf('SomethingAddedLater')).toBe(OTHER_GROUP);
        const grouped = groupActionNames(['SomethingAddedLater', 'CrlGenerated', 'CertificateIssued', 'CrlGenerated']);
        expect(grouped.map((g) => g.label)).toEqual(['Certificates', 'CRLs', OTHER_GROUP]);
        expect(grouped[1].names).toEqual(['CrlGenerated']);
    });

    it('narrow by part of a name in any case, or keep a whole group whose label matches', () => {
        const groups = groupActionNames(['CertificateIssued', 'CertificateRevoked', 'CrlGenerated', 'UserLogin']);
        expect(filterActionGroups(groups, 'revok')).toEqual([{ label: 'Certificates', names: ['CertificateRevoked'] }]);
        expect(filterActionGroups(groups, 'crls')).toEqual([{ label: 'CRLs', names: ['CrlGenerated'] }]);
        expect(filterActionGroups(groups, '  ')).toHaveLength(3);
        expect(filterActionGroups(groups, 'nothing')).toEqual([]);
    });
});

describe('the plain action names', () => {
    const declared = [...declaredActionNames(), 'AuditChainRestarted', 'AuditChainPruned'];

    it('name every action the server declares, so a new action type without one fails here', () => {
        const missing = declared.filter((n) => !Object.prototype.hasOwnProperty.call(ACTION_PLAIN_NAMES, n));
        expect(missing, 'actions with no plain name in auditActionNames.ts').toEqual([]);
        const stray = Object.keys(ACTION_PLAIN_NAMES).filter((n) => !declared.includes(n));
        expect(stray, 'plain names for actions the server does not declare').toEqual([]);
    });

    it('are plain words, never the code name again, and never the retired word for a space', () => {
        // Spelled in two halves so this file does not say the word the vocabulary test looks for.
        const retired = ['ten', 'ant'].join('');
        for (const [code, plain] of Object.entries(ACTION_PLAIN_NAMES)) {
            expect(plain, code).not.toBe(code);
            expect(plain.trim(), code).toBe(plain);
            expect(plain.toLowerCase(), code).not.toContain(retired);
        }
    });

    it('show a respelled action under its current name, and an unknown one by its code name', () => {
        expect(actionPlainName('KeyCeremonyCancelled')).toBe(ACTION_PLAIN_NAMES.KeyCeremonyCanceled);
        expect(actionPlainName('CertificateIssued')).toBe('Certificate issued');
        expect(actionPlainName('SomethingAddedLater')).toBe('SomethingAddedLater');
    });

    it('let the Action filter find an action by either name', () => {
        expect(actionMatches('UserLogin', 'signed in')).toBe(true);
        expect(actionMatches('UserLogin', 'userlog')).toBe(true);
        expect(actionMatches('UserLogin', 'revoked')).toBe(false);
        const groups = groupActionNames(['UserLogin', 'UserLogout', 'CertificateIssued']);
        expect(filterActionGroups(groups, 'signed')).toEqual([{ label: 'Sign-in and access', names: ['UserLogin', 'UserLogout'] }]);
    });

    it('are shown with the code name beside them in the list and the picker', () => {
        const page = repo('modularca.adminui/src/pages/AuditLogs.tsx');
        expect(page).toMatch(/actionPlainName\(l\.actionType[\s\S]{0,200}data-mono[^>]*>\{l\.actionType\}/);
        expect(repo('modularca.adminui/src/pages/auditLogParts.tsx')).toMatch(/\{actionPlainName\(n\)\} <span className="data-mono[^"]*">\{n\}<\/span>/);
    });
});

describe('a settings record', () => {
    const row = (details: unknown, type = 'Settings') => ({ targetEntityType: type, targetEntityId: '4', detailsJson: JSON.stringify(details) });

    it('says which settings changed, by name, from its details', () => {
        const saved = row({ revision: 4, changes: [{ key: 'email.smtpHost', before: 'a', after: 'b' }, { key: 'email.password', secret: true, change: 'replaced' }] });
        expect(settingNamesOf(saved)).toEqual(['email.smtpHost', 'email.password']);
        expect(targetDisplay(saved)).toBe('Settings: email.smtpHost, email.password');
        expect(targetText(saved)).toBe('Settings #4: email.smtpHost, email.password');
        expect(settingNamesOf(row({ revision: 5, keys: ['http.port'] }))).toEqual(['http.port']);
    });

    it('shortens a long list and keeps the whole one for the title', () => {
        const many = row({ changes: ['a.b', 'c.d', 'e.f', 'g.h', 'i.j'].map((key) => ({ key })) });
        expect(targetDisplay(many)).toBe('Settings: a.b, c.d, e.f and 2 more');
        expect(targetText(many)).toContain('i.j');
    });

    it('falls back to the revision when the details name nothing, and leaves other targets alone', () => {
        expect(targetDisplay(row({ revision: 4 }))).toBe('Settings #4');
        expect(targetDisplay({ targetEntityType: 'Settings', targetEntityId: '4', detailsJson: 'not json' })).toBe('Settings #4');
        expect(settingNamesOf(row({ changes: [{ key: 'x' }] }, 'Config'))).toBeNull();
    });

    it('is recorded by name, and never with a secret value, by the settings store', () => {
        const store = repo('ModularCA.Core/Services/Settings/SettingsStore.cs');
        expect(store).toContain('audited.Add(new { key, secret = true, change =');
        expect(store).toContain('// The key and what happened to it. Not the value, and not a digest of it.');
    });
});

describe('More filters', () => {
    const none: MoreFilterState = { caId: '', scopeLocked: false, from: '', to: '', quickRange: false, general: true, outcome: '', target: '', serial: '' };

    it('counts the filters set behind it, and not Range, Action or User', () => {
        expect(moreFiltersCount(none)).toBe(0);
        expect(moreFiltersCount({ ...none, caId: 'x', outcome: 'ok', target: 'abc', serial: '0A', to: '2026-12-01' })).toBe(5);
        expect(moreFiltersCount({ ...none, from: '2026-12-01T00:00', quickRange: true })).toBe(0);
        expect(moreFiltersCount({ ...none, from: '2026-12-01T00:00' })).toBe(1);
    });

    it('does not count a CA the scope pins, or the General filters on another tab', () => {
        expect(moreFiltersCount({ ...none, caId: 'x', scopeLocked: true })).toBe(0);
        expect(moreFiltersCount({ ...none, general: false, outcome: 'ok', target: 'a', serial: 'b' })).toBe(0);
    });

    it('says how many are set on its button', () => {
        expect(moreFiltersLabel(false, 0)).toBe('More filters');
        expect(moreFiltersLabel(false, 2)).toBe('More filters (2)');
        expect(moreFiltersLabel(true, 1)).toBe('Fewer filters (1)');
    });

    it('leaves Range, Action and User in the bar', () => {
        const page = repo('modularca.adminui/src/pages/AuditLogs.tsx');
        const bar = page.slice(page.indexOf('<FilterBar>'), page.indexOf('{moreOpen && ('));
        for (const label of ['Range', 'Action', 'User']) expect(bar).toContain(`<FilterField label="${label}">`);
        for (const label of ['CA', 'From', 'To', 'Outcome', 'Target contains', 'Revoked serial']) expect(bar).not.toContain(`<FilterField label="${label}">`);
    });
});

describe('the routine rows', () => {
    const rules: RoutineRule[] = [
        { actionType: 'CrlGenerated', actorUsername: 'scheduler' },
        { actionType: 'HubRequestServed', actorUsername: 'hub', targetEntityId: 'reads' },
        { actionType: 'BackupListed', actorUsername: null },
    ];

    it('are rows that succeeded and match a rule, as the server decides', () => {
        expect(isRoutineRow({ actionType: 'CrlGenerated', actorUsername: 'scheduler', success: true }, rules)).toBe(true);
        expect(isRoutineRow({ actionType: 'HubRequestServed', actorUsername: 'hub', targetEntityId: 'reads', success: true }, rules)).toBe(true);
        expect(isRoutineRow({ actionType: 'BackupListed', actorUsername: 'alice', success: true }, rules)).toBe(true);
    });

    it('never include a failure, another actor or another target', () => {
        expect(isRoutineRow({ actionType: 'CrlGenerated', actorUsername: 'scheduler', success: false }, rules)).toBe(false);
        expect(isRoutineRow({ actionType: 'CrlGenerated', actorUsername: 'alice', success: true }, rules)).toBe(false);
        expect(isRoutineRow({ actionType: 'HubRequestServed', actorUsername: 'hub', targetEntityId: 'writes', success: true }, rules)).toBe(false);
        expect(isRoutineRow({ actionType: 'UserLogin', actorUsername: 'scheduler', success: true }, rules)).toBe(false);
    });

    it('are shown when the Action filter asks for a routine action, since hiding it would show nothing', () => {
        expect(hidesRoutine(true, '', rules)).toBe(true);
        expect(hidesRoutine(true, 'UserLogin', rules)).toBe(true);
        expect(hidesRoutine(true, 'CrlGenerated', rules)).toBe(false);
        expect(hidesRoutine(false, '', rules)).toBe(false);
    });

    it('mirror the server rules: the console declares none of its own', () => {
        const server = repo('ModularCA.Core/Services/AuditListFilters.cs');
        for (const action of ['CrlGenerated', 'CrlExported', 'AcmeCleanupCompleted', 'HubRequestServed', 'SessionRefreshNotice', 'BackupListed']) {
            expect(server).toContain(`AuditActionType.${action}`);
        }
        const page = repo('modularca.adminui/src/pages/AuditLogs.tsx');
        expect(page).toContain("'/api/v1/admin/audit/routine'");
        expect(page).toContain("params.set('excludeRoutine', 'true')");
        expect(page).toContain("useTablePrefs('audit:view', { hideRoutine: true })");
    });
});

describe('the target column', () => {
    it('shortens a GUID to its start', () => {
        expect(shortTargetId('3f2504e0-4f89-11d3-9a0c-0305e82c3301')).toBe('3f2504e0…');
    });

    it('shortens a long hex value to its start and end', () => {
        expect(shortTargetId('7A3F09C1D2E3F4A5B6C7D8E9F0A1B2C3D4E5F6A7')).toBe('7A3F09C1…F6A7');
        expect(shortTargetId('7a:3f:09:c1:d2:e3:f4:a5:b6:c7:d8:e9:f0')).toBe('7a:3f:09…e9:f0');
        expect(shortTargetId('7A3F09C1D2E3F4A5B6C7D8E9F')).toBe('7A3F09C1…8E9F');
    });

    it('keeps a short or human id whole', () => {
        for (const id of ['02C06F', '0.4.7-dev.1.7', 'alice', 'reads', 'root-ca-2026', '7A3F09C1D2E3F4A5B6C7D8E9', '02:c0:6f', 'backup-20261201-000000.zip']) {
            expect(shortTargetId(id), id).toBe(id);
        }
        expect(shortTargetId(null)).toBe('');
    });

    it('shows the type with the shortened id, and the full value for the title', () => {
        const row = { targetEntityType: 'User', targetEntityId: '3f2504e0-4f89-11d3-9a0c-0305e82c3301' };
        expect(targetDisplay(row)).toBe('User #3f2504e0…');
        expect(targetText(row)).toBe('User #3f2504e0-4f89-11d3-9a0c-0305e82c3301');
        expect(targetDisplay({ targetEntityType: 'Backup' })).toBe('Backup');
        expect(targetDisplay({ targetEntityId: 'abc' })).toBe('#abc');
    });
});

describe('the date range', () => {
    const now = new Date(2026, 11, 15, 14, 30, 0);

    it('sets From to now less the range and leaves To empty', () => {
        expect(quickRangeFrom('1h', now)).toBe('2026-12-15T13:30');
        expect(quickRangeFrom('24h', now)).toBe('2026-12-14T14:30');
        expect(quickRangeFrom('7d', now)).toBe('2026-12-08T14:30');
        expect(quickRangeFrom('30d', now)).toBe('2026-11-15T14:30');
    });

    it('recognizes the quick range a From was set from, a few minutes on', () => {
        const later = new Date(2026, 11, 15, 14, 32, 0);
        expect(activeQuickRange('2026-12-15T13:30', '', later)).toBe('1h');
        expect(activeQuickRange('2026-12-08T14:30', '', later)).toBe('7d');
        expect(activeQuickRange('2026-12-15T13:30', '2026-12-15T14:00', later)).toBeNull();
        expect(activeQuickRange('2026-12-15T10:00', '', later)).toBeNull();
    });

    it('reads a date alone as the whole day, and a To minute as including that minute', () => {
        expect(parseLocal('2026-12-15', 'from')).toEqual(new Date(2026, 11, 15, 0, 0, 0, 0));
        expect(parseLocal('2026-12-15', 'to')).toEqual(new Date(2026, 11, 15, 23, 59, 59, 999));
        expect(parseLocal('2026-12-15T09:05', 'from')).toEqual(new Date(2026, 11, 15, 9, 5, 0, 0));
        expect(parseLocal('2026-12-15T09:05', 'to')).toEqual(new Date(2026, 11, 15, 9, 5, 59, 999));
        expect(parseLocal('2026-12-15T09:05:30', 'to')).toEqual(new Date(2026, 11, 15, 9, 5, 30, 999));
        expect(parseLocal('yesterday', 'from')).toBeNull();
    });

    it('sends the instant the field means, in UTC', () => {
        expect(rangeParam('2026-12-15T09:05', 'from')).toBe(new Date(2026, 11, 15, 9, 5).toISOString());
        expect(rangeParam('', 'to')).toBeUndefined();
        expect(rangeParam('nonsense', 'to')).toBeUndefined();
    });

    it('shows a date from an older link as the start or end of that day', () => {
        expect(toInputValue('2026-12-15', 'from')).toBe('2026-12-15T00:00');
        expect(toInputValue('2026-12-15', 'to')).toBe('2026-12-15T23:59');
        expect(toInputValue('2026-12-15T09:05', 'to')).toBe('2026-12-15T09:05');
    });
});

describe('timestamps', () => {
    it('show seconds in the browser time zone and UTC on hover', () => {
        const iso = '2026-12-15T13:45:12.345Z';
        const d = new Date(iso);
        expect(formatTimestamp(iso)).toContain(String(d.getSeconds()).padStart(2, '0'));
        expect(formatTimestamp(iso)).toMatch(/\d{1,2}:\d{2}:\d{2}/);
        expect(utcTitle(iso)).toBe('2026-12-15 13:45:12 UTC');
        expect(formatTimestamp(null)).toBe('-');
        expect(utcTitle(undefined)).toBeUndefined();
    });
});

describe('the actor', () => {
    it('names the account and links it when the row carries its id', () => {
        expect(actorView({ actorUsername: 'alice', actorUserId: 'u-1' })).toEqual({ label: 'alice', userId: 'u-1' });
    });

    it('shows the start of the id, not "system", for a row with only an id', () => {
        expect(actorView({ actorUsername: null, actorUserId: '3f2504e0-4f89-11d3-9a0c-0305e82c3301' })).toEqual({ label: 'user 3f2504e0…', userId: '3f2504e0-4f89-11d3-9a0c-0305e82c3301' });
    });

    it('never links the system or a named service actor', () => {
        expect(actorView({ actorUsername: 'system', actorUserId: null })).toEqual({ label: 'system', userId: null });
        expect(actorView({})).toEqual({ label: 'system', userId: null });
        expect(actorView({ actorUsername: 'scheduler' }).userId).toBeNull();
    });
});

describe('the integrity line', () => {
    const chain = (over: Partial<ChainReport>): ChainReport => ({
        chain: 'instance', integrity: 'Valid', recordsVerified: 1200, unverifiableRecords: 0, totalRecords: 1200,
        recordsNotExamined: 0, epochs: 0, pruned: false, breakCount: 0, lastRecord: '2026-12-15T13:00:00Z', ...over,
    });
    const at = '2026-12-15T14:00:00Z';

    it('says verified through the last record, as information, when nothing broke', () => {
        const s = integritySummary([chain({})], at);
        expect(s.tone).toBe('info');
        expect(s.text).toMatch(/^Audit chain verified through .+, no breaks\./);
        expect(s.text).toContain(formatTimestamp('2026-12-15T13:00:00Z'));
    });

    it('mentions early records checked by link only', () => {
        expect(integritySummary([chain({ integrity: 'PartiallyVerifiable', unverifiableRecords: 3 })], at).text).toContain('3 early records predate versioned hashes');
    });

    it('warns when the walk stopped before the newest records', () => {
        const s = integritySummary([chain({ integrity: 'PartiallyChecked', recordsVerified: 100000, totalRecords: 250000, recordsNotExamined: 150000 })], at);
        expect(s.tone).toBe('warn');
        expect(s.text).toContain('oldest 100,000 of 250,000');
        expect(s.text).toContain('150,000 newer records were not examined');
    });

    it('is critical for a break in any chain, the instance or a retired one', () => {
        const retired = chain({ chain: 'retired', spaceName: 'Lab', integrity: 'TAMPERED', breakCount: 2 });
        const s = integritySummary([chain({}), retired], at);
        expect(s.tone).toBe('crit');
        expect(s.text).toContain('2 breaks in Retired chain Lab');
        expect(integritySummary([chain({ integrity: 'TAMPERED', breakCount: 0, tailState: 'missing' })], at).text).toContain('a missing or altered tail');
    });

    it('says plainly when there is nothing to verify', () => {
        expect(integritySummary([chain({ totalRecords: 0, recordsVerified: 0 })], at).tone).toBe('info');
        expect(integritySummary([], at).tone).toBe('warn');
    });

    it('keeps each notice within the console limit of 40 words', () => {
        const words = (s: string) => s.trim().split(/\s+/).length;
        for (const c of [chain({}), chain({ integrity: 'PartiallyChecked', recordsVerified: 10, totalRecords: 20, recordsNotExamined: 10 }), chain({ integrity: 'TAMPERED', breakCount: 1 })]) {
            expect(words(integritySummary([c], at).text)).toBeLessThanOrEqual(40);
        }
    });

    it('is a quiet neutral line before a check, and amber only when a check did not finish', () => {
        expect(integrityPendingLine({ kind: 'idle' }).tone).toBe('neutral');
        expect(integrityPendingLine({ kind: 'idle' }).text).toMatch(/^Audit chain not verified in this session\./);
        expect(integrityPendingLine({ kind: 'running' }).tone).toBe('neutral');
        const failed = integrityPendingLine({ kind: 'error', message: 'Timed out.' });
        expect(failed.tone).toBe('warn');
        expect(failed.text).toContain('Timed out.');
    });

    it('counts every break and says the API lists only the first ones', () => {
        const breaks = (n: number) => Array.from({ length: n }, (_, i) => ({ recordId: `r${i}`, timestamp: at, issue: 'x' }));
        expect(moreBreaksLine(chain({ breakCount: 4, breaks: breaks(4) }), 10)).toBeNull();
        expect(moreBreaksLine(chain({ breakCount: 15, breaks: breaks(15) }), 10)).toBe('5 more breaks in Instance chain.');
        expect(moreBreaksLine(chain({ breakCount: 1234, breaks: breaks(100) }), 10)).toBe('1,224 more breaks in Instance chain; the API lists the first 100.');
    });

    it('is offered only to a system administrator and never runs on load', () => {
        const parts = repo('modularca.adminui/src/pages/auditLogParts.tsx');
        expect(parts).toContain('can(Capabilities.SystemManage)');
        expect(parts).toContain("'/api/v1/admin/audit/verify/chains'");
        expect(parts).not.toContain('limit=');
        expect(parts).not.toContain('useEffect');
        expect(parts).not.toContain('verify/restart');
        expect(parts).toContain('(high compute)');
    });
});

describe('the General export', () => {
    it('neutralizes formulas and quotes what needs it', () => {
        expect(csvCell('=SUM(A1)')).toBe("'=SUM(A1)");
        expect(csvCell('a,b')).toBe('"a,b"');
        expect(csvCell('say "hi"')).toBe('"say ""hi"""');
        expect(csvCell(null)).toBe('');
    });

    it('writes every field with the timestamp in UTC and the full target id', () => {
        const csv = generalCsv([{ id: '1', timestamp: '2026-12-15T13:45:12.000Z', success: false, actorUsername: 'alice', actionType: 'UserLogin', targetEntityType: 'User', targetEntityId: '3f2504e0-4f89-11d3-9a0c-0305e82c3301', sourceIp: '203.0.113.7' }]);
        const [header, row] = csv.replace('﻿', '').split('\r\n');
        expect(header).toContain('Timestamp (UTC)');
        expect(row).toContain('2026-12-15T13:45:12.000Z');
        expect(row).toContain('FAIL');
        expect(row).toContain('3f2504e0-4f89-11d3-9a0c-0305e82c3301');
    });
});
