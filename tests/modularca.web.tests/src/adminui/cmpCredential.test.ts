import { describe, expect, it } from 'vitest';
import {
    buildOpensslCmpCommand, drawerTitle, isCmpCredentialRow, tokenColumnLabel, validateReferenceValue,
} from '@adminui/components/cmpCredential';

/**
 * The helpers behind the CMP credential form and the token table's handling of CMP rows.
 *
 * The list endpoint never returns a CMP credential's secret, and returns null for its token
 * column, so a table that assumed every row had a token rendered "…" for CMP rows and titled
 * the drawer "Token …". These pin the row-type distinction and the reference-value rules the
 * form enforces before the request is sent.
 */
describe('CMP credential rows', () => {
    it('are recognised by the usedForCmp flag, not by the absence of a token', () => {
        expect(isCmpCredentialRow({ usedForCmp: true, token: null })).toBe(true);
        expect(isCmpCredentialRow({ usedForCmp: false, token: null })).toBe(false);
        expect(isCmpCredentialRow({ id: 'abc' })).toBe(false);
    });

    it('show the reference value in the token column, since the secret is never returned', () => {
        expect(tokenColumnLabel({ usedForCmp: true, cmpReferenceValue: 'printer-fleet' })).toBe('CMP · printer-fleet');
        expect(tokenColumnLabel({ usedForCmp: true })).toBe('CMP · (no reference)');
    });

    it('identify bearer tokens by row id, because the token value is no longer returned', () => {
        // Only a hash of the token is stored, so the list endpoint returns no token at all. A
        // column that showed the token now shows the row's handle instead.
        expect(tokenColumnLabel({ id: '8f14e45f-ceea-467a-9b3b-000000000000', token: null }))
            .toBe('Token 8f14e45f…');
        expect(tokenColumnLabel({ token: null })).toBe('Token (unidentified)');
    });

    it('title the drawer by reference value rather than a missing token', () => {
        expect(drawerTitle({ usedForCmp: true, cmpReferenceValue: 'printer-fleet' })).toBe('CMP credential printer-fleet');
        expect(drawerTitle({ id: '8f14e45f-ceea-467a-9b3b-000000000000' })).toBe('Token 8f14e45f…');
    });

    it('title the drawer by the name it was given, when it has one', () => {
        expect(drawerTitle({ name: '  Lobby kiosk ', id: '8f14e45f-ceea-467a-9b3b-000000000000' })).toBe('Lobby kiosk');
        expect(drawerTitle({ name: ' ', usedForCmp: true, cmpReferenceValue: 'printers' })).toBe('CMP credential printers');
    });
});

describe('reference value validation', () => {
    it('accepts the characters a senderKID and a shell argument both tolerate', () => {
        expect(validateReferenceValue('cmp-probe')).toBeNull();
        expect(validateReferenceValue('fleet.printers:site-2@acme')).toBeNull();
    });

    it('refuses empty, overlong, and shell-hostile values', () => {
        expect(validateReferenceValue('')).not.toBeNull();
        expect(validateReferenceValue('   ')).not.toBeNull();
        expect(validateReferenceValue('a'.repeat(65))).not.toBeNull();
        expect(validateReferenceValue('has space')).not.toBeNull();
        expect(validateReferenceValue('quote"d')).not.toBeNull();
    });
});

describe('the example command', () => {
    it('names the address the server gave and the reference, and never carries the secret', () => {
        const cmd = buildOpensslCmpCommand('https://ca.example.test/cmp/staging-ca-r1', 'cmp-probe');
        expect(cmd).toContain('-server https://ca.example.test/cmp/staging-ca-r1');
        expect(cmd).toContain('-ref "cmp-probe"');
        expect(cmd).toContain('<shared secret>');
        expect(cmd).toContain('-cmd ir');
    });

    it('leaves a visible placeholder when the server gave no address', () => {
        expect(buildOpensslCmpCommand(null, 'r')).toContain('-server <CMP address of the CA>');
    });
});
