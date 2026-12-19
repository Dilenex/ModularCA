import { describe, expect, it } from 'vitest';
import { eventActionLabel, generalAuditPath } from '@adminui/components/logPanelModel';
import { actionPlainName } from '@adminui/pages/auditActionNames';
import { ACTION_GROUPS } from '@adminui/pages/auditActionGroups';
import { isRoutineRow } from '@adminui/pages/auditLogModel';

/**
 * The Events panel names the console's audit actions as Audit Logs does, leaves out the routine
 * rows by the server's rule while the reader hides them there, and refresh-token reuse has its own
 * name, group and is never routine.
 */
describe('the Events panel', () => {
    it("names the console's actions by their Audit Logs names and a protocol's by its operation", () => {
        expect(eventActionLabel('App', 'BackupListed')).toBe(actionPlainName('BackupListed'));
        expect(eventActionLabel('App', 'MfaTotpFailed')).toBe('Authenticator code refused');
        expect(eventActionLabel('App', 'SomethingNew')).toBe('SomethingNew');
        expect(eventActionLabel('EST', 'simpleenroll')).toBe('simpleenroll');
        expect(eventActionLabel('App', null)).toBe('');
    });

    it('asks the server to leave out routine rows only while they are hidden on Audit Logs', () => {
        expect(generalAuditPath(true)).toBe('/api/v1/admin/audit?pageSize=50&excludeRoutine=true');
        expect(generalAuditPath(false)).toBe('/api/v1/admin/audit?pageSize=50');
    });
});

describe('refresh-token reuse in the audit log', () => {
    it('has its own name, sits with sign-in and access, and is never routine', () => {
        expect(actionPlainName('RefreshTokenReuse')).toBe('Session ended: refresh token reuse');
        expect(ACTION_GROUPS.find((g) => g.names.includes('RefreshTokenReuse'))?.label).toBe('Sign-in and access');
        const rules = [{ actionType: 'SessionRefreshNotice', actorUsername: null, targetEntityId: null, description: 'x' }];
        expect(isRoutineRow({ actionType: 'RefreshTokenReuse', actorUsername: 'rita', success: false }, rules)).toBe(false);
    });
});
