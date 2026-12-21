import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
    ACME_TABS, KEY_STATUS_WORDS, accountsQuery, readAccountsPage, STATE_WORDS, stateWords, UNBOUND_KEYS_NOTICE, accountStatusBadge, accountStatusWords, auditLink, canDeactivate,
    certbotCommand, dateInputValue, deactivateMessage, eabRequiredCaNames, eabRequirementSummary, expiryFromInput, hasUnboundKeys,
    instanceEabSummary, keyScope, keyStatus, newKeyBody, newKeyProblem, offersCertbot, pickDirectory, readDirectories, readEabKey,
    servingDirectories, stateSentence, tabFromQuery,
    type AcmeAccount, type AcmeDirectory, type EabKey,
} from '@adminui/pages/acmePage';

/**
 * The ACME page: the pure model, and what the page's source can say. This project has no
 * browser, so nothing here shows the page drawn.
 */

const ROOT = resolve(__dirname, '../../../..');
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');

const directory = (over: Partial<AcmeDirectory> = {}): AcmeDirectory => ({
    caId: 'a', caName: 'Issuing A', caLabel: 'issuing-a', spaceName: null, clientAddress: 'https://pki.example/acme/issuing-a/directory',
    state: 'answering', reasons: [], notIssuing: false, eabRequired: false, eabRequiredByCa: false, stockClientsRefused: null, ...over,
});

const PQC_ONLY = 'PQC Only is on for the instance, so only a CSR for an ML-DSA, SLH-DSA or Composite ML-DSA key is issued. '
    + 'Certbot, acme.sh, Caddy and Traefik make RSA or ECDSA keys, so their orders are refused.';

const key = (over: Partial<EabKey> = {}): EabKey => ({
    id: 'k1', keyId: 'eab-1', description: null, isUsed: false, usedAt: null, usedByAccountId: null, createdAt: '2026-12-01T00:00:00Z',
    expiresAt: null, certificateAuthorityId: 'a', caName: 'Issuing A', caLabel: 'issuing-a', ...over,
});

const account = (status: string): AcmeAccount => ({
    id: 'acc', status, contact: [], createdAt: '2026-12-01T00:00:00Z', certificateAuthorityId: 'a', caName: 'Issuing A', caLabel: 'issuing-a',
    jwkThumbprint: 't', eabKeyId: null, orders: 0, lastOrderAt: null,
});

describe('the directories as the server reports them', () => {
    it('keeps what it can use and drops what it cannot', () => {
        const all = readDirectories({
            protocolEnabledInstanceWide: true,
            externalAccountRequiredInstanceWide: false,
            directories: [
                { caId: 'a', caName: 'Issuing A', caLabel: 'issuing-a', clientAddress: 'https://x/acme/issuing-a/directory', state: 'cannotRun', reasons: ['No profile.', 3], eabRequired: true, eabRequiredByCa: true },
                { caId: 'b', state: 'unknown' },
                null,
            ],
        });
        expect(all.directories).toHaveLength(1);
        expect(all.directories[0]).toMatchObject({ caId: 'a', state: 'cannotRun', reasons: ['No profile.'], eabRequired: true });
        expect(readDirectories(undefined)).toEqual({ protocolEnabledInstanceWide: false, externalAccountRequiredInstanceWide: false, directories: [] });
    });

    it('says whether the directory answers, and why not', () => {
        expect(STATE_WORDS.answering).toBe('Answering');
        expect(stateSentence(directory())).toMatch(/answers/);
        expect(stateSentence(directory({ state: 'offInstanceWide' }))).toMatch(/switched off instance-wide/);
        expect(stateSentence(directory({ state: 'offForCa', reasons: ["ACME is not enabled for CA 'issuing-a'."] }))).toBe("The directory does not answer. ACME is not enabled for CA 'issuing-a'.");
        expect(stateSentence(directory({ state: 'cannotRun', reasons: ['The CA is expired.'] }))).toBe('The directory answers, but every order is refused. The CA is expired.');
        expect(stateWords(directory({ state: 'cannotRun' }))).toBe('Cannot run');
        // A CA that is not issuing still revokes through ACME, so its directory is not said to be unable to run.
        const notIssuing = directory({ state: 'cannotRun', notIssuing: true, reasons: ['The CA is disabled.'] });
        expect(stateWords(notIssuing)).toBe('Not issuing');
        expect(stateSentence(notIssuing)).toBe('The directory answers and revocation works, but every new order is refused. The CA is disabled.');
    });

    it('opens the CA the scope names, else keeps the one shown, else the first', () => {
        const list = [directory({ caId: 'a' }), directory({ caId: 'b' })];
        expect(pickDirectory(list, 'b', 'a')).toBe('b');
        expect(pickDirectory(list, 'z', 'b')).toBe('b');
        expect(pickDirectory(list, null, 'gone')).toBe('a');
        expect(pickDirectory([], null, null)).toBeNull();
    });
});

describe('a directory whose CA refuses the common clients\' keys', () => {
    it('reads why from the server, and nothing when it does not say', () => {
        const answer = readDirectories({ directories: [
            { caId: 'a', caName: 'Issuing A', state: 'answering', stockClientsRefused: PQC_ONLY },
            { caId: 'b', caName: 'Issuing B', state: 'answering' },
        ] });
        expect(answer.directories.map((d) => d.stockClientsRefused)).toEqual([PQC_ONLY, null]);
    });

    it('is not said to issue orders, and gets no certbot command', () => {
        const refused = directory({ stockClientsRefused: PQC_ONLY });
        expect(stateSentence(refused)).toBe('The directory answers.');
        expect(stateSentence(directory())).toBe('The directory answers, and orders are issued.');
        expect(offersCertbot(refused)).toBe(false);
        expect(offersCertbot(directory())).toBe(true);
        expect(offersCertbot(directory({ state: 'cannotRun' }))).toBe(false);
        expect(offersCertbot(directory({ clientAddress: null }))).toBe(false);
    });
});

describe('the client address card', () => {
    it('lists each CA whose directory answers', () => {
        const list = servingDirectories([
            directory({ caId: 'a' }), directory({ caId: 'b', state: 'cannotRun' }), directory({ caId: 'c', state: 'offForCa' }), directory({ caId: 'd', state: 'offInstanceWide' }),
        ]);
        expect(list.map((d) => d.caId)).toEqual(['a', 'b']);
    });

    it('names each CA by its display name, as wide as the header, with a certbot command only where it works', () => {
        const page = read('modularca.adminui/src/pages/AcmeManagement.tsx');
        expect(page).toContain('servingDirectories(all.directories)');
        expect(page).toContain('serving.map((d) =>');
        expect(page).toContain('serving.filter(offersCertbot)');
        expect(page).toContain('<section className={cardClass} aria-labelledby="acme-client-address">');
        expect(page).not.toContain('lg:w-1/2');
        expect(page).not.toContain('d.caLabel ?');
        expect(page).toContain('d.stockClientsRefused && <FieldHint tone="warn">');
    });
});

describe('the account key requirement across CAs', () => {
    it('says what the instance setting does without reading as the CA\'s setting', () => {
        expect(instanceEabSummary(true)).toBe('Account keys: required at every CA');
        expect(instanceEabSummary(false)).toBe('Account keys: set for each CA');
        const card = read('modularca.adminui/src/components/AcmePoliciesCard.tsx');
        expect(card).not.toContain("'Off'}, CAA");
        expect(card).toContain('instanceEabSummary(');
    });

    const all = (instance: boolean, ...required: boolean[]) => ({
        protocolEnabledInstanceWide: true,
        externalAccountRequiredInstanceWide: instance,
        directories: required.map((r, i) => directory({ caId: `c${i}`, caName: `CA ${i}`, eabRequired: r })),
    });

    it('counts the CAs that require one', () => {
        expect(eabRequirementSummary(all(false, true, false, false))).toBe('Required on 1 CA');
        expect(eabRequirementSummary(all(false, true, true, false))).toBe('Required on 2 CAs');
        expect(eabRequirementSummary(all(false, false, false))).toBe('Not required on any CA');
        expect(eabRequiredCaNames(all(false, false, true))).toEqual(['CA 1']);
    });

    it('says when the instance requires one of every CA', () => {
        expect(eabRequirementSummary(all(true, true, true))).toBe('Required on every CA (instance setting)');
    });
});

describe('the certbot command', () => {
    it('points certbot at the directory', () => {
        expect(certbotCommand('https://pki.example/acme/a/directory', false))
            .toBe('certbot certonly \\\n  --server https://pki.example/acme/a/directory \\\n  --standalone \\\n  -d host.example.com');
    });

    it('asks for the account key where the CA requires one', () => {
        const command = certbotCommand('https://pki.example/acme/a/directory', true);
        expect(command).toContain('--eab-kid <key-id>');
        expect(command).toContain('--eab-hmac-key <hmac-key>');
    });
});

describe('links and tabs', () => {
    it('opens the ACME tab of Audit Logs, for one CA when given', () => {
        expect(auditLink()).toBe('/audit?tab=ACME');
        expect(auditLink('a b')).toBe('/audit?tab=ACME&caId=a%20b');
    });

    it('has the three tabs, accounts first', () => {
        expect(ACME_TABS.map((t) => t.label)).toEqual(['Accounts', 'Account keys (EAB)', 'Settings']);
        expect(tabFromQuery('keys')).toBe('keys');
        expect(tabFromQuery('nonsense')).toBe('accounts');
        expect(tabFromQuery(null)).toBe('accounts');
    });
});

describe('accounts', () => {
    it('names a deactivation by who made it', () => {
        expect(accountStatusWords('valid')).toBe('Valid');
        expect(accountStatusWords('deactivated')).toBe('Deactivated by its client');
        expect(accountStatusWords('revoked')).toBe('Deactivated by an administrator');
        expect(accountStatusBadge('revoked')).toBe('revoked');
    });

    it('deactivates a valid account only, and says what that does', () => {
        expect(canDeactivate(account('valid'))).toBe(true);
        expect(canDeactivate(account('deactivated'))).toBe(false);
        expect(canDeactivate(account('revoked'))).toBe(false);
        expect(deactivateMessage(account('valid'))).toMatch(/pending orders are canceled/);
        expect(deactivateMessage(account('valid'))).toMatch(/stay valid/);
    });
});

describe('the page of accounts', () => {
    it('asks the server for one page, in the top-bar scope, with the text to find', () => {
        expect(accountsQuery({ page: 2, pageSize: 50, caId: 'ca 1', spaceId: 's', search: ' mail@x ' }))
            .toBe('page=2&pageSize=50&caId=ca+1&search=mail%40x');
        expect(accountsQuery({ page: 0, pageSize: 25, caId: null, spaceId: 's', search: '' })).toBe('page=1&pageSize=25&spaceId=s');
    });

    it('reads a page and its total', () => {
        expect(readAccountsPage({ items: [account('valid')], totalCount: 40 })).toMatchObject({ totalCount: 40 });
        expect(readAccountsPage(null)).toEqual({ items: [], totalCount: 0 });
    });
});

describe('account keys', () => {
    const now = new Date('2026-12-17T12:00:00Z');

    it('reads a key in either case and never carries key material', () => {
        const k = readEabKey({ Id: 'k', KeyId: 'eab-1', IsUsed: true, CertificateAuthorityId: null, HmacKey: 'secret' });
        expect(k).toMatchObject({ id: 'k', keyId: 'eab-1', isUsed: true, certificateAuthorityId: null });
        expect(JSON.stringify(k)).not.toContain('secret');
    });

    it('is ready, used or expired', () => {
        expect(keyStatus(key(), now)).toBe('active');
        expect(keyStatus(key({ isUsed: true }), now)).toBe('used');
        expect(keyStatus(key({ expiresAt: '2026-12-01T00:00:00Z' }), now)).toBe('expired');
        expect(KEY_STATUS_WORDS.active).toBe('Ready');
    });

    it('says which CA accepts it, and that an older key is accepted at every CA', () => {
        expect(keyScope(key())).toBe('Issuing A');
        expect(keyScope(key({ certificateAuthorityId: null }))).toBe('Any CA');
        expect(hasUnboundKeys([key()])).toBe(false);
        expect(hasUnboundKeys([key({ certificateAuthorityId: null })])).toBe(true);
        expect(hasUnboundKeys([key({ certificateAuthorityId: null, isUsed: true })])).toBe(false);
        const words = `${UNBOUND_KEYS_NOTICE.title} ${UNBOUND_KEYS_NOTICE.detail}`.split(/\s+/).length;
        expect(words).toBeGreaterThanOrEqual(20);
        expect(words).toBeLessThanOrEqual(40);
    });

    it('takes an expiry at the end of the chosen day, or none', () => {
        expect(expiryFromInput('', now)).toEqual({ expiresAt: null, problem: null });
        const later = expiryFromInput('2027-01-16', now);
        expect(later.problem).toBeNull();
        expect(new Date(later.expiresAt!).getTime()).toBe(new Date(2027, 0, 16, 23, 59, 59).getTime());
        expect(expiryFromInput('2026-12-01', now).problem).toMatch(/already passed/);
        expect(expiryFromInput('soon', now).problem).toMatch(/date/);
        expect(dateInputValue(new Date(2026, 11, 17, 12), 30)).toBe('2027-01-16');
    });

    it('is bound to the CA chosen, with its expiry', () => {
        expect(newKeyProblem({ caId: '', expires: '' }, now)).toMatch(/Choose the CA/);
        expect(newKeyProblem({ caId: 'a', expires: '2027-01-16' }, now)).toBeNull();
        expect(newKeyBody({ caId: 'a', expires: '', description: '  ' }, now))
            .toEqual({ certificateAuthorityId: 'a', expiresAt: undefined, description: undefined });
    });
});

describe('the page source', () => {
    const page = read('modularca.adminui/src/pages/AcmeManagement.tsx');

    it('opens the one section of the Settings tab', () => {
        expect(read('modularca.adminui/src/components/AcmePoliciesCard.tsx')).toContain('useState(true)');
    });


    it('shows the absolute address the server gives, not one built from the console origin', () => {
        expect(page).toContain('/api/v1/admin/acme/directories');
        expect(page).not.toContain('API_BASE');
    });

    it('drops the directory dump, the audit table and the column of MAC dots', () => {
        expect(page).not.toContain('Directory Response');
        expect(page).not.toContain('/api/v1/admin/audit/acme');
        expect(page).not.toContain('MAC Key');
        expect(page).not.toContain('••');
    });

    it('deactivates an account with step-up', () => {
        expect(page).toContain('StepUpOps.DeactivateAcmeAccount');
        expect(page).toContain('/deactivate');
    });
});
