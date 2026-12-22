import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { splitDesignatedRequestProfiles, splitUsableRequestProfiles, type RequestCa } from '@adminui/pages/requestCaPicker';
import { requestFormDescription } from '@adminui/pages/requestProfileDescription';
import { planCardLayout } from '@shared/cardLayout';
import { SELF_TILE_IDS, selfDashboardCards } from '@adminui/pages/self/selfServiceLayout';
import {
    NAMES_UNREADABLE_WARNING, changedNamesSummary, nameChanges, nameChangesLine, namesBefore, namesUnreadable, sansToIssue, showsNamesToIssue, subjectToIssue,
} from '@adminui/pages/requestNames';

/**
 * Findings of the browser walk of 0.5.0-dev.1.21 on an upgraded install: the request forms'
 * request-profile list and description.
 */

const source = (file: string) => readFileSync(fileURLToPath(new URL(`../../../../${file}`, import.meta.url)), 'utf8').replace(/\r\n/g, '\n');

describe('the management request form offers the request profiles self-service offers on the CA', () => {
    const ca: RequestCa = { id: 'ca-1', name: 'Issuing CA', spaceId: 's1' } as RequestCa;
    const tls = { id: 'cp-tls', name: 'TLS Server', spaceId: 's1' };
    const internal = { id: 'cp-int', name: 'TLS Server (Internal)', spaceId: 's2' };

    it('holds back one whose designated certificate profiles the CA cannot issue under, as self-service does', () => {
        const web = { id: 'rp-web', name: 'Web TLS', certificateAuthorityId: null, designatedCertProfileIds: ['cp-tls'], certProfiles: [tls] };
        const webInternal = { id: 'rp-int', name: 'Web TLS (Internal)', certificateAuthorityId: null, designatedCertProfileIds: ['cp-int'], certProfiles: [internal] };
        const any = { id: 'rp-any', name: 'Anything', certificateAuthorityId: null, designatedCertProfileIds: [] as string[], certProfiles: [] as typeof tls[] };

        const admin = splitDesignatedRequestProfiles([web, webInternal, any], ca, [tls]);
        expect(admin.usable.map((p) => p.name)).toEqual(['Web TLS', 'Anything']);
        expect(admin.unusable.map((p) => p.name)).toEqual(['Web TLS (Internal)']);
        // Self-service agrees on the two that name profiles; one naming none is the operator's alone.
        const user = splitUsableRequestProfiles([web, webInternal, any], ca);
        expect(user.unusable.map((p) => p.name)).toEqual(['Web TLS (Internal)', 'Anything']);
    });

    it('holds nothing back while the certificate profile list is not known, and offers nothing with no CA', () => {
        const webInternal = { id: 'rp-int', name: 'Web TLS (Internal)', designatedCertProfileIds: ['cp-int'] };
        expect(splitDesignatedRequestProfiles([webInternal], ca, null).usable).toHaveLength(1);
        expect(splitDesignatedRequestProfiles([webInternal], null, [tls])).toEqual({ usable: [], unusable: [] });
    });

    it('is the split the management form uses, beside the same hint', () => {
        const form = source('modularca.adminui/src/components/CertificateRequestForm.tsx');
        expect(form).toContain(': splitDesignatedRequestProfiles(caRequestProfiles, chosenCa, caIssuableCertProfiles);');
        expect(form).toContain('Not offered on this CA: ');
    });
});

describe('a request profile description on the request forms', () => {
    it('drops the stored sentences about approval, which the form states for itself', () => {
        expect(requestFormDescription('TLS certificates for web servers. Auto-approved via ACME challenges.')).toBe('TLS certificates for web servers.');
        expect(requestFormDescription('Requires manual admin approval.')).toBeNull();
        expect(requestFormDescription('Device certificates. Auto-approved via CMP message protection. SANs required.')).toBe('Device certificates. SANs required.');
        expect(requestFormDescription('Code signing certificates. No SANs. Each request waits for an approver other than the requester.')).toBe('Code signing certificates. No SANs.');
        expect(requestFormDescription('Internal server certificates with organization fields.')).toBe('Internal server certificates with organization fields.');
        expect(requestFormDescription(null)).toBeNull();
    });

    it('is what the form shows under the request profile', () => {
        const form = source('modularca.adminui/src/components/CertificateRequestForm.tsx');
        expect(form).toContain('requestFormDescription(listedProfile?.description)');
        expect(form).not.toContain('<FieldHint>{listedProfile.description}</FieldHint>');
    });
});

describe('the self-service Dashboard counters', () => {
    it('are the header counters, three in a row or one under another, never two and a lone one', () => {
        expect(SELF_TILE_IDS).toEqual(['tile-active', 'tile-expiring', 'tile-revoked']);
        // No count tile is a card, so the card layout never puts one alone on a line.
        for (const expiring of [false, true]) {
            for (const width of [700, 900, 1100, 1300, 1570, 1800, 2200]) {
                const plan = planCardLayout(selfDashboardCards({ expiring }), width);
                expect(plan.cards.some((c) => c.id.startsWith('tile-'))).toBe(false);
            }
        }
        const page = source('modularca.adminui/src/pages/self/Dashboard.tsx');
        expect(page).toContain('<CounterGrid count={SELF_TILE_IDS.length} label="Your certificates">');
        // CounterGrid lays three out one to a row, then all three across: no 2 + 1.
        expect(source('modularca.adminui/src/components/CounterGrid.tsx')).toContain("3: 'grid-cols-1 @[39rem]:grid-cols-3',");
    });
});

describe('the names a request will be issued under', () => {
    // A reissue under new names held for approval, as the request list sends it.
    const held = {
        subjectName: 'CN=host.example', subjectAlternativeNames: ['DNS:host.example'],
        hasNameOverrides: true, effectiveSubjectName: 'CN=renamed.example',
        effectiveSubjectAlternativeNames: ['DNS:renamed.example', 'DNS:host.example'],
        supersedesCertificateId: 'cert-1', supersedesCertificateSubject: 'CN=host.example',
        supersedesCertificateSubjectAlternativeNames: ['DNS:host.example', 'IP:10.0.0.1'],
    };

    it('are the server effective names, beside the replaced certificate, with each change named', () => {
        expect(showsNamesToIssue(held)).toBe(true);
        expect(subjectToIssue(held)).toBe('CN=renamed.example');
        expect(sansToIssue(held)).toEqual(['DNS:renamed.example', 'DNS:host.example']);
        const before = namesBefore(held)!;
        expect(before.label).toBe('Replaced certificate');
        const changes = nameChanges(held, before);
        expect(changes).toEqual({ subjectChanged: true, added: ['DNS:renamed.example'], removed: ['IP:10.0.0.1'] });
        expect(nameChangesLine(changes)).toBe('Changes: subject changed, 1 SAN added, 1 SAN removed.');
    });

    it('compare an uploaded request with overrides to what it asked for, and leave a plain one alone', () => {
        const overridden = { subjectName: 'CN=asked', subjectAlternativeNames: '["DNS:asked.example"]', hasNameOverrides: true, effectiveSubjectName: 'CN=set', effectiveSubjectAlternativeNames: ['DNS:asked.example'] };
        expect(namesBefore(overridden)!.label).toBe('As requested');
        expect(nameChangesLine(nameChanges(overridden, namesBefore(overridden)!))).toBe('Changes: subject changed.');
        const plain = { subjectName: 'CN=plain', subjectAlternativeNames: '["DNS:plain.example"]', effectiveSubjectName: 'CN=plain', effectiveSubjectAlternativeNames: ['DNS:plain.example'] };
        expect(showsNamesToIssue(plain)).toBe(false);
        expect(namesBefore(plain)).toBeNull();
        // An older server that sends no effective names: the requested ones.
        expect(subjectToIssue({ subject: 'CN=old' })).toBe('CN=old');
        expect(sansToIssue({ subjectAlternativeNames: '["DNS:old.example"]' })).toEqual(['DNS:old.example']);
    });

    it('label the comparison "Names to be issued"', () => {
        const component = source('modularca.adminui/src/components/NamesToIssue.tsx');
        expect(component).toContain('heading="Names to be issued"');
        expect(component).toContain('{nameChangesLine(changes)}');
    });

    it('are shown on the request page, above Approve and in the Issue dialog', () => {
        const page = source('modularca.adminui/src/pages/CertificateRequestDetail.tsx');
        expect(page).toContain("const title = subjectToIssue(csr) || 'Certificate Request';");
        expect(page).toContain("<DetailField label={namesShown ? 'Subject to be issued' : 'Subject'} value={namesUnreadable(csr) ? 'Cannot be read' : subjectToIssue(csr)} />");
        expect(page).toContain("<DetailField label={namesShown ? 'SANs to be issued' : 'SANs'} value={namesUnreadable(csr) ? 'Cannot be read' : sansToIssueText(csr)} />");
        expect(page).toContain('{namesShown && <div className="pb-2"><NamesToIssue request={csr} /></div>}');
        const issueDialog = page.slice(page.indexOf('title="Issue Certificate"'), page.indexOf('{/* Reject modal */}'));
        expect(issueDialog).toContain('<NamesToIssue request={csr} />');
        expect(page).not.toContain('csr.subjectName || csr.subject');
    });

    it('are shown in the approve and issue dialogs of the request list, and the list names the subject to be issued', () => {
        const list = source('modularca.adminui/src/pages/CertificateRequests.tsx');
        expect(list).toContain("{bulk.type !== 'deny' && bulk.rows.some(showsNamesToIssue) && (");
        expect(list).toContain('<NamesToIssue request={c} />');
        expect(list).toContain("render: (c) => <span className=\"text-sm text-ink truncate\" title={subjectToIssue(c) || undefined}>{dnDisplayName(subjectToIssue(c))}</span>");
        expect(list).not.toContain('c.subjectName || c.subject');
        expect(source('modularca.adminui/src/pages/Dashboard.tsx')).toContain('<span className="truncate">{subjectToIssue(csr)}</span>');
    });
});

describe('names to be issued that cannot be read', () => {
    const replacing = {
        subject: 'CN=old.example', subjectAlternativeNames: ['DNS:old.example'], supersedesCertificateId: 'cert-1',
        supersedesCertificateSubject: 'CN=old.example', supersedesCertificateSubjectAlternativeNames: ['DNS:old.example'],
    };

    it('are never shown as the requested names: a warning says issuing will be refused', () => {
        const unread = { ...replacing, effectiveSubjectName: null, effectiveSubjectAlternativeNames: null };
        expect(namesUnreadable(unread)).toBe(true);
        expect(namesUnreadable({ ...unread, effectiveSubjectName: 'CN=new.example' })).toBe(true);
        expect(namesUnreadable({ ...replacing, effectiveSubjectName: 'CN=new.example', effectiveSubjectAlternativeNames: [] })).toBe(false);
        // A request with no overrides that replaces nothing shows its requested names, as before.
        expect(namesUnreadable({ subject: 'CN=plain', effectiveSubjectName: null })).toBe(false);
        expect(NAMES_UNREADABLE_WARNING).toContain('issuing it will be refused');
        const component = source('modularca.adminui/src/components/NamesToIssue.tsx');
        expect(component).toContain('if (namesUnreadable(request))');
        expect(component).toContain('<p className="text-xs font-semibold text-warn">{NAMES_UNREADABLE_WARNING}</p>');
    });

    it('keeps an empty effective subject rather than falling back to the requested one', () => {
        expect(subjectToIssue({ subject: 'CN=requested', effectiveSubjectName: '' })).toBe('');
        expect(subjectToIssue({ subject: 'CN=requested', effectiveSubjectName: null })).toBe('CN=requested');
    });
});

describe('the bulk approve and issue dialog', () => {
    const plain = (n: number) => ({ subject: `CN=plain-${n}.example`, subjectAlternativeNames: [] as string[] });
    const renamed = (n: number, sans: string[]) => ({
        subject: `CN=old-${n}.example`, subjectAlternativeNames: [`DNS:old-${n}.example`], supersedesCertificateId: `cert-${n}`,
        supersedesCertificateSubject: `CN=old-${n}.example`, supersedesCertificateSubjectAlternativeNames: [`DNS:old-${n}.example`],
        effectiveSubjectName: `CN=new-${n}.example`, effectiveSubjectAlternativeNames: sans,
    });

    it('sums up every selected request that changes names above the scrolling comparisons', () => {
        const many = Array.from({ length: 40 }, (_, i) => `DNS:host-${i}.example`);
        const rows = [renamed(1, many), plain(2), renamed(3, ['DNS:new-3.example']), plain(4),
            { ...renamed(5, []), effectiveSubjectName: null, effectiveSubjectAlternativeNames: null }];
        const summary = changedNamesSummary(rows)!;
        expect(summary.line).toBe('3 of 5 selected change names:');
        expect(summary.entries).toEqual([
            'CN=new-1.example: subject changed, 40 SANs added, 1 SAN removed',
            'CN=new-3.example: subject changed, 1 SAN added, 1 SAN removed',
            'CN=old-5.example: names cannot be read',
        ]);
        expect(changedNamesSummary([plain(1), plain(2)])).toBeNull();
        const list = source('modularca.adminui/src/pages/CertificateRequests.tsx');
        const summaryAt = list.indexOf('{bulkNames.line}');
        expect(summaryAt).toBeGreaterThan(0);
        expect(summaryAt).toBeLessThan(list.indexOf('<div className="max-h-60 overflow-y-auto space-y-3">'));
    });
});
