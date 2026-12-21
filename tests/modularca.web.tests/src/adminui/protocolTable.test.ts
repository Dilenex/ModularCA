import { existsSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
    CELL_WORDS, PROTOCOLS, cellLabel, cellState, cellWords, defaultsSpace, flattenCas, hiddenProtocols, lacksRequestProfile, linkedProtocol,
    rowOf, takesProfiles, toTableCa, visibleProtocols, type TableCa,
} from '@adminui/pages/protocolTable';

/**
 * The Protocol Configuration page's table of CAs by protocol: the pure model, and what the page's
 * source can say. This project has no browser, so nothing here shows the table drawn.
 */

const ROOT = resolve(__dirname, '../../../..');
// Line endings are normalized: a checkout on Windows has CRLF.
const read = (rel: string): string => readFileSync(join(ROOT, rel), 'utf8').replace(/\r\n/g, '\n');

const ca = (rows: TableCa['rows'], over: Partial<TableCa> = {}): TableCa =>
    ({ id: 'a', name: 'Issuing A', spaceId: 's1', spaceName: 'Space One', rows, ...over });

describe('a CA of the hierarchy as the table reads it', () => {
    const raw = {
        id: 'a', name: 'Issuing A', spaceId: 's1', spaceName: 'Space One',
        protocolConfigs: [{ protocol: 'acme', enabled: true, requestProfileId: 'rp' }, { protocol: 'EST', enabled: false, requestProfileId: null }],
    };

    it('takes its protocols from the hierarchy, in upper case, with the request profile each names', () => {
        expect(toTableCa(raw)).toEqual({
            id: 'a', name: 'Issuing A', spaceId: 's1', spaceName: 'Space One',
            rows: [{ protocol: 'ACME', enabled: true, requestProfileId: 'rp' }, { protocol: 'EST', enabled: false, requestProfileId: null }],
        });
    });

    it('prefers rows loaded since, so a save shows in the table', () => {
        expect(toTableCa(raw, [{ protocol: 'EST', enabled: true }]).rows).toEqual([{ protocol: 'EST', enabled: true }]);
        expect(toTableCa(raw, []).rows).toEqual([]);
        expect(toTableCa(raw, null).rows).toHaveLength(2);
    });

    it('carries the server\'s reasons a protocol cannot run, but not the PQC Only note on MSAE', () => {
        const advisory = { reason: 'ProtocolProfilesNotAssigned', message: 'ACME on this CA has no profile.' };
        const note = { reason: 'PqcOnlyMsaeClassicalKeys', message: 'Classical keys are refused.' };
        const withReasons = { ...raw, protocolConfigs: [{ protocol: 'ACME', enabled: true, advisories: [advisory, { reason: 1 }] }, { protocol: 'MSAE', enabled: true, advisories: [note] }] };
        expect(toTableCa(withReasons).rows).toEqual([
            { protocol: 'ACME', enabled: true, blockers: [advisory] },
            { protocol: 'MSAE', enabled: true },
        ]);
    });

    it('survives a CA with nothing on it', () => {
        expect(toTableCa({ certificateId: 'c' })).toEqual({ id: 'c', name: 'c', spaceId: null, spaceName: '', rows: [] });
    });

    it('leaves out the System Signing CA and keeps its children', () => {
        const tree = [{ id: 'sys', label: 'system-signing-ca', children: [{ id: 'x' }] }, { id: 'r', children: [{ id: 'i' }] }];
        expect(flattenCas(tree).map((c) => c.id)).toEqual(['x', 'r', 'i']);
    });
});

describe('a cell', () => {
    const blocker = { reason: 'ScepRequiresRsaKey', message: 'SCEP needs an RSA key.' };

    it('is on, off or cannot run, and off for a protocol the CA has no configuration for', () => {
        const a = ca([{ protocol: 'ACME', enabled: true }, { protocol: 'EST', enabled: false }, { protocol: 'SCEP', enabled: true, blockers: [blocker] }]);
        expect(cellState(a, 'acme')).toBe('on');
        expect(cellState(a, 'EST')).toBe('off');
        expect(cellState(a, 'SCEP')).toBe('cannotRun');
        expect(cellState(a, 'CMP')).toBe('off');
        expect(CELL_WORDS).toEqual({ on: 'On', off: 'Off', cannotRun: 'Cannot run' });
        expect(cellWords(a, 'SCEP')).toBe('Cannot run');
        // Held only because its CA is not issuing: it still answers there.
        const disabled = ca([{ protocol: 'ACME', enabled: true, blockers: [{ reason: 'CaDisabled', message: 'The CA is disabled.' }] }]);
        expect(cellWords(disabled, 'ACME')).toBe('Not issuing');
        expect(cellLabel(disabled, 'ACME')).toContain('ACME on');
        expect(cellLabel(disabled, 'ACME')).toContain(': Not issuing. The CA is disabled.');
    });

    it('marks an enabled issuing protocol with no request profile, and only when the feed says so', () => {
        expect(lacksRequestProfile({ protocol: 'ACME', enabled: true, requestProfileId: null })).toBe(true);
        expect(lacksRequestProfile({ protocol: 'ACME', enabled: true, requestProfileId: 'rp' })).toBe(false);
        expect(lacksRequestProfile({ protocol: 'ACME', enabled: false, requestProfileId: null })).toBe(false);
        expect(lacksRequestProfile({ protocol: 'OCSP', enabled: true, requestProfileId: null })).toBe(false);
        expect(lacksRequestProfile({ protocol: 'ACME', enabled: true })).toBe(false);
        expect(lacksRequestProfile(null)).toBe(false);
    });

    it('says its state, the reason it cannot run and a missing request profile in words', () => {
        const a = ca([{ protocol: 'SCEP', enabled: true, blockers: [blocker], requestProfileId: null }, { protocol: 'ACME', enabled: true, requestProfileId: 'rp' }]);
        expect(cellLabel(a, 'SCEP')).toBe('SCEP on Issuing A: Cannot run. SCEP needs an RSA key. No request profile. Opens its settings.');
        expect(cellLabel(a, 'ACME')).toBe('ACME on Issuing A: On. Opens its settings.');
        expect(cellLabel(a, 'EST')).toBe('EST on Issuing A: Off. Opens its settings.');
        expect(rowOf(a, 'acme')?.requestProfileId).toBe('rp');
    });

    it('is for a protocol that issues, or OCSP, which takes no profile', () => {
        expect(PROTOCOLS.filter((p) => !takesProfiles(p))).toEqual(['OCSP']);
    });
});

describe('the columns', () => {
    it('are the protocols switched on instance-wide, every one when that could not be read', () => {
        expect(visibleProtocols(null)).toEqual([...PROTOCOLS]);
        expect(visibleProtocols(['ACME', 'OCSP'])).toEqual(['ACME', 'OCSP']);
        expect(hiddenProtocols(['ACME', 'OCSP'])).toEqual(['EST', 'SCEP', 'CMP', 'MSAE']);
        expect(hiddenProtocols(null)).toEqual([]);
    });

    it('take a link\'s protocol only when it is one shown', () => {
        expect(linkedProtocol('msae', ['MSAE', 'EST'])).toBe('MSAE');
        expect(linkedProtocol('ACME', ['MSAE'])).toBeNull();
        expect(linkedProtocol(null, ['MSAE'])).toBeNull();
    });
});

describe('the defaults the button opens', () => {
    const cas = [ca([], { id: 'a', spaceId: 's1', spaceName: 'Space One' }), ca([], { id: 'b', spaceId: null, spaceName: '' })];

    it('are the space the scope names, or the space of the CA it names, else the instance\'s', () => {
        expect(defaultsSpace({ caId: null, spaceId: 's1' }, cas)).toEqual({ spaceId: 's1', spaceName: 'Space One' });
        expect(defaultsSpace({ caId: 'a', spaceId: null }, cas)).toEqual({ spaceId: 's1', spaceName: 'Space One' });
        expect(defaultsSpace({ caId: 'b', spaceId: null }, cas)).toEqual({ spaceId: null, spaceName: null });
        expect(defaultsSpace({ caId: null, spaceId: null }, cas)).toEqual({ spaceId: null, spaceName: null });
        expect(defaultsSpace({ caId: null, spaceId: 's9' }, cas)).toEqual({ spaceId: 's9', spaceName: null });
    });
});

describe('the page', () => {
    const page = read('modularca.adminui/src/pages/ProtocolConfig.tsx');

    it('has no map any more', () => {
        expect(existsSync(join(ROOT, 'modularca.adminui/src/pages/ProtocolMap.tsx'))).toBe(false);
        expect(existsSync(join(ROOT, 'modularca.adminui/src/pages/protocolMapModel.ts'))).toBe(false);
        expect(page).not.toContain('ProtocolMap');
        expect(read('modularca.adminui/src/index.css')).not.toContain('protocol-map');
    });

    it('picks a CA in one way: the table of the CAs in scope, with its own find box, and no CA or space dropdown', () => {
        expect(page).toContain('() => allCas.filter((ca) => inScope(caIdOf(ca))).map((ca) => toTableCa(ca, freshRows[caIdOf(ca)])),');
        expect(page).toMatch(/<DataTable<TableCa>[\s\S]*?\bfindable\b/);
        for (const id of ['protocol-space', 'protocol-ca', 'protocol-ca-filter']) expect(page).not.toContain(`id="${id}"`);
    });

    it('opens a protocol\'s settings from a cell, a button that says whether it is open', () => {
        expect(page).toContain('<button type="button" aria-pressed={pressed} aria-label={label} title={label}');
        expect(page).toContain('onClick={(e) => { e.stopPropagation(); open(ca.id, protocol); }}');
    });

    it('saves through the same call, second-factor check and reload', () => {
        expect(page).toContain('const saved = await apiPutWithMfa<any>(`/api/v1/admin/protocol-configs/${caId}/${protocol}`, requestBody(protocol, form), requireStepUp, StepUpOps.UpdateProtocolConfig, caId);');
        expect(page).toContain('const caId = saveTarget(configState, formCaId);');
        // The defaults are saved by their own component, to their own endpoint; the page only reads
        // them, for the request profile designated for each protocol.
        expect(page).not.toMatch(/api(Put|Delete)[A-Za-z]*(<any>)?\(`\/api\/v1\/admin\/protocol-defaults/);
        expect(page).toContain('apiGet<any>(`/api/v1/admin/protocol-defaults${scope ?');
    });

    it('reads every CA\'s protocols from the hierarchy it already loads, with no request per CA for the table', () => {
        // Seven reads, and the protocol defaults of the open CA's scope, once per scope.
        expect(page.split('apiGet<any>(').length - 1).toBe(8);
        expect(page).toContain("apiGet<any>('/api/v1/admin/request-profiles'),");
    });

    it('gives the defaults for new CAs their own button', () => {
        expect(page).toMatch(/<button type="button" onClick=\{\(\) => \{ setShowDefaults\(true\);[^>]*>\s*Defaults for New CAs\s*<\/button>/);
        expect(page).toContain('spaceId={defaults.spaceId}');
    });

    it('lays the settings out in a card of the card layout, notices inside it, and Enabled as a switch', () => {
        expect(page).toContain('<section aria-labelledby="protocol-settings-heading" className="bg-raised border border-line rounded-lg overflow-hidden">');
        expect(page).toContain('protocolConfigCards({ protocols: protocols.length, panel: panelOpen })');
        expect(page).not.toContain('<div className="lg:w-1/2 space-y-4">');
        expect(page).toContain('<ToggleField label="Enabled" checked={form.enabled}');
        expect(page).not.toContain('labelSide="left"');
        expect(page).not.toContain('<option value="true"');
    });

    it('offers Update only after a change, and Create for a protocol with no configuration', () => {
        expect(page).toContain('const canSave = !saving && !problem && (config ? changed : true);');
        expect(page).toContain("{saving ? 'Saving...' : config ? 'Update' : 'Create Configuration'}");
    });

    it('shows the client address with a Copy button, as the server builds it', () => {
        expect(page).toContain("const address: string | null = config?.clientAddress ?? null;");
        expect(page).toContain('<label htmlFor="protocol-client-address" className={labelClass}>Client Address</label>');
        expect(page).toContain('aria-label={`Copy the ${protocol} address`}>Copy</button>');
    });

    it('warns about CMP from the CA certificate\'s key usage, as the CA page does', () => {
        expect(page).toContain('carriesDigitalSignature: ca?.certificate?.carriesDigitalSignature');
    });

    it('writes the RFC section in words, never as an escape in an attribute', () => {
        expect(page).not.toContain('\\u00A7');
        expect(page).toContain('RFC 8555 section 7.3.4');
    });

    it('labels its fields natively, gives every button a type, and keeps American spelling', () => {
        for (const id of ['protocol-signing-profile', 'protocol-cert-profile', 'protocol-request-profile', 'protocol-client-address']) {
            expect(page).toContain(`<label htmlFor="${id}"`);
            expect(page).toContain(`id="${id}"`);
        }
        expect(page.split('<button').length - 1).toBe(page.split('<button type="button"').length - 1);
        expect(page).not.toMatch(/Modular CA|\b(enrolment|behaviour|licence|colour|centre)/i);
        expect(page).not.toContain('dark:hover:text-gray-900');
    });

    it('keeps the advisories, at the one severity every page gives a protocol that cannot run', () => {
        expect(page).toContain('severity={PROTOCOL_CANNOT_RUN.severity}');
        expect(page).not.toContain("severity={config?.enabled ? 'error' : 'warning'}");
    });
});

describe('links into the page', () => {
    it('keep their scope query, which the page reads through the top-bar scope', () => {
        const readiness = read('ModularCA.Core/Services/Msae/MsaeReadinessService.cs');
        expect(readiness).toContain('Path = $"/authorities/protocols{scope}"');
        expect(read('modularca.adminui/src/App.tsx')).toContain('<Route path="/authorities/protocols"');
        expect(read('modularca.adminui/src/pages/ProtocolConfig.tsx')).toContain('const { caId: scopeCaId, spaceId: scopeSpaceId, inScope, spaces } = useScope();');
    });
});
