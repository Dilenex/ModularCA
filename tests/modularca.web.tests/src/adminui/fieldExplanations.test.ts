import { readFileSync, readdirSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { describe, expect, it } from 'vitest';
import { ALL_FIELD_EXPLANATIONS, NEW_CA_FIELD_EXPLANATIONS, REQUEST_FIELD_EXPLANATIONS } from '@adminui/fieldExplanations';
import { TOURS } from '@adminui/tours/tourDefinitions';
import { STOP_TEXT_MAX_WORDS, STOP_TEXT_MIN_WORDS, wordCount } from '@adminui/tours/tourModel';

/**
 * The (i) beside a field: a button that opens an explanation underneath it. The component needs
 * a browser to be seen working, which this project does not have; what is pinned here is the
 * texts (their length, their spelling, and that a tour part for the same field is the same
 * string), the parts of the component's source that make it a disclosure and not a tooltip, and
 * that the two forms of the first round use it for the fields agreed.
 */

const repo = resolve(__dirname, '../../../..');
const adminSrc = join(repo, 'modularca.adminui/src');
// Line endings are normalized: a checkout on Windows has CRLF, and these tests match source text over several lines.
const readFrom = (path: string) => readFileSync(path, 'utf8').replace(/\r\n/g, '\n');
const read = (relative: string) => readFrom(join(adminSrc, relative));

function sourceFiles(dir: string): string[] {
    return readdirSync(dir, { withFileTypes: true }).flatMap((entry) => {
        const path = join(dir, entry.name);
        if (entry.isDirectory()) return entry.name === 'node_modules' ? [] : sourceFiles(path);
        return entry.name.endsWith('.tsx') ? [path] : [];
    });
}

const allParts = TOURS.flatMap((tour) => tour.stops.flatMap((stop) => (stop.parts ?? []).map((part) => ({ tour: tour.id, part }))));

describe('the text behind an (i)', () => {
    it('is 20 to 40 words, as every notice in the console', () => {
        expect(ALL_FIELD_EXPLANATIONS.length).toBe(16);
        for (const { title, text } of ALL_FIELD_EXPLANATIONS) {
            const words = wordCount(text);
            expect(words, `${title}: ${words} words`).toBeGreaterThanOrEqual(STOP_TEXT_MIN_WORDS);
            expect(words, `${title}: ${words} words`).toBeLessThanOrEqual(STOP_TEXT_MAX_WORDS);
        }
        expect([STOP_TEXT_MIN_WORDS, STOP_TEXT_MAX_WORDS]).toEqual([20, 40]);
    });

    it('names the product as one word and uses American spelling', () => {
        const british = /\b(enrolment|behaviour|licence|cancelled|organisation|colour|authorise[ds]?)\b/i;
        for (const { title, text } of ALL_FIELD_EXPLANATIONS) {
            expect(`${title} ${text}`, title).not.toMatch(/Modular CA/i);
            expect(`${title} ${text}`, title).not.toMatch(british);
        }
    });

    it('has a title that names its field, and no two fields share a title or a text', () => {
        for (const { title } of ALL_FIELD_EXPLANATIONS) expect(title.trim()).not.toBe('');
        expect(new Set(ALL_FIELD_EXPLANATIONS.map((e) => e.title)).size).toBe(ALL_FIELD_EXPLANATIONS.length);
        expect(new Set(ALL_FIELD_EXPLANATIONS.map((e) => e.text)).size).toBe(ALL_FIELD_EXPLANATIONS.length);
    });

    it('is one sentence or more of plain text: it ends with a period and carries no markup', () => {
        for (const { title, text } of ALL_FIELD_EXPLANATIONS) {
            expect(text, title).toMatch(/\.$/);
            expect(text, title).not.toMatch(/[<>{}`]|\s{2,}|^\s|\s$/);
        }
    });
});

describe('one text, two uses', () => {
    const byTitle = new Map(ALL_FIELD_EXPLANATIONS.map((e) => [e.title, e.text]));

    it('gives a tour part named after a field that has an (i) the same text', () => {
        const shared = allParts.filter(({ part }) => byTitle.has(part.title));
        // The four fields of step 1 on four stops (a crash course and a walkthrough on each side), and the three key options on two.
        expect(shared).toHaveLength(4 * 4 + 3 * 2);
        for (const { tour, part } of shared) expect(part.text, `${tour} / ${part.title}`).toBe(byTitle.get(part.title));
    });

    it('covers every part that points into the request form, so none is written beside the source', () => {
        const texts = new Set<string>(Object.values(REQUEST_FIELD_EXPLANATIONS).map((e) => e.text));
        const formParts = allParts.filter(({ part }) => /^request-(field|key)-/.test(part.target));
        expect(formParts.length).toBeGreaterThan(0);
        for (const { tour, part } of formParts) expect(texts.has(part.text), `${tour} / ${part.title}`).toBe(true);
        expect(new Set(formParts.map(({ part }) => part.title))).toEqual(new Set(Object.values(REQUEST_FIELD_EXPLANATIONS).map((e) => e.title)));
    });

    it('has the tours refer to the explanations and not carry a copy', () => {
        const tours = read('tours/tourDefinitions.ts');
        for (const key of Object.keys(REQUEST_FIELD_EXPLANATIONS)) {
            expect(tours.match(new RegExp(`\\.\\.\\.REQUEST_FIELD_EXPLANATIONS\\.${key} \\}`, 'g')), key).toHaveLength(1);
        }
        for (const { title, text } of ALL_FIELD_EXPLANATIONS) expect(tours.includes(text), title).toBe(false);
    });
});

describe('the (i) component', () => {
    const forms = readFrom(join(repo, 'shared/common/src/components/forms.tsx'));
    const section = (from: string, to: string) => forms.slice(forms.indexOf(from), forms.indexOf(to, forms.indexOf(from)));
    const button = section('export const InfoButton', 'export const InfoPanel');
    const panel = section('export const InfoPanel', 'export const InfoField');
    const field = section('export const InfoField', 'export const ToggleField');
    // The code of each, without the comment that follows it and introduces the next.
    const code = (text: string) => text.slice(0, text.lastIndexOf('\n/**'));

    it('is a real button that says what it is about and whether it is open', () => {
        const source = code(button);
        expect(source).toContain('<button\n        type="button"');
        expect(source).toContain('aria-label={`About ${name}`}');
        expect(source).toContain('aria-expanded={open}');
        expect(source).toContain('aria-controls={panelId}');
        expect(source).toContain('onClick={() => onToggle(!open)}');
    });

    it('closes on Escape while open, and keeps the key from closing what is around the form', () => {
        expect(code(button)).toContain("if (e.key === 'Escape' && open) {\n                e.stopPropagation();\n                onToggle(false);");
    });

    it('opens on a press only: nothing in it reacts to the pointer passing over or to focus', () => {
        for (const source of [code(button), code(panel), code(field)]) {
            expect(source).not.toMatch(/onMouse|onPointer|onFocus|onBlur|group-hover|group-focus|peer-hover|role="tooltip"|\btitle=/);
            expect(source).not.toMatch(/\.focus\(\)/);
        }
    });

    it('shows its state in the accent color, keeps the focus ring, and follows the dark-mode hover rule', () => {
        const source = code(button);
        expect(source).toContain("open ? 'border-accent bg-accent-soft text-accent-ink' : 'border-line-strong text-ink-muted hover:bg-hover'");
        expect(source).not.toMatch(/outline-none|dark:hover:text-gray-900/);
    });

    it('puts the explanation in the flow under the field, in the document only while open, in a polite live region', () => {
        const source = code(panel);
        expect(source).toContain('<div id={id} aria-live="polite">\n        {open && (');
        expect(source).toContain('border border-info/40 bg-info-soft');
        expect(source).not.toMatch(/\b(absolute|fixed|sticky|z-\d+|shadow-\w+)\b/);
    });

    it('keeps the button outside the label, and the label pointing at its control', () => {
        const source = code(field);
        expect(source).toContain('? <label htmlFor={htmlFor} className={infoLabelClass}>{label}</label>');
        const label = source.indexOf('</label>');
        const info = source.indexOf('<InfoButton ');
        expect(label).toBeGreaterThan(0);
        expect(info).toBeGreaterThan(label);
        expect(source.slice(source.indexOf('<label'), label)).not.toContain('InfoButton');
        expect(code(button)).not.toContain('<label');
        // The children (the control and its hints) come before the explanation.
        expect(source.indexOf('{children}')).toBeGreaterThan(info);
        expect(source.indexOf('<InfoPanel ')).toBeGreaterThan(source.indexOf('{children}'));
    });

    it('leaves the top bar its tooltip, and says when to use which', () => {
        const tip = section('export const InfoTip', 'export const InfoButton');
        expect(tip).toContain('role="tooltip"');
        expect(section(' * A small (i) that shows', 'export const InfoTip')).toContain('Which of the three to use');
        expect(read('components/BadgeSwitcher.tsx')).toContain('<InfoTip');
    });
});

describe('the forms that show these texts', () => {
    const requestForm = read('components/CertificateRequestForm.tsx');
    const caForm = read('pages/CaManagement.tsx');

    it('shows each field of step 1 of the request form its text as the hint line under it, with no (i), the label pointing at its control', () => {
        const fields: Array<[string, string, keyof typeof REQUEST_FIELD_EXPLANATIONS]> = [
            ['Request Profile', 'request-profile', 'requestProfile'],
            ['Certificate Profile', 'cert-profile', 'certProfile'],
            ['Signing Profile', 'signing-profile', 'signingProfile'],
        ];
        for (const [label, id, key] of fields) {
            expect(REQUEST_FIELD_EXPLANATIONS[key].title).toBe(label);
            expect(requestForm, label).toContain(`<label htmlFor="${id}" className={labelClass}>${label}</label>`);
            expect(requestForm, label).toContain(`<FieldHint>{REQUEST_FIELD_EXPLANATIONS.${key}.text}</FieldHint>`);
            expect(requestForm.match(new RegExp(`\\bid="${id}"`, 'g')), id).toHaveLength(1);
        }
        expect(requestForm).toContain('<FieldHint>{REQUEST_FIELD_EXPLANATIONS.ca.text}</FieldHint>');
        // A single CA is shown, not chosen: there is no control for the label to point at.
        expect(requestForm).toContain(': <label htmlFor="request-ca" className={labelClass}>Certificate Authority</label>}');
        expect(requestForm).toContain('<select\n                                        id="request-ca"');
        // One help per field: the request form carries no (i) at all.
        expect(requestForm).not.toMatch(/<Info(Field|Button|Panel)\b/);
    });

    it('lists step 1 in the order the profiles narrow each other: CA, request, certificate, signing', () => {
        const order = ['request-field-ca', 'request-field-request-profile', 'request-field-cert-profile', 'request-field-signing-profile']
            .map((target) => requestForm.indexOf(`data-tour="${target}"`));
        expect(order.every((at) => at > 0)).toBe(true);
        expect([...order].sort((a, b) => a - b)).toEqual(order);
    });

    it('offers the three key options as underlined tabs, with the chosen one\'s text as one hint line under them', () => {
        for (const [tab, target] of [['paste', 'request-key-paste'], ['upload', 'request-key-upload'], ['generate', 'request-key-generate']]) {
            expect(requestForm, tab).toContain(`role="tab" aria-selected={tab === '${tab}'} data-tour="${target}"`);
        }
        expect(requestForm).toContain('<div className="tab-strip" role="tablist" aria-label="How the key is supplied">');
        expect(requestForm).toContain("const KEY_TAB_EXPLANATION = { paste: 'keyPaste', upload: 'keyUpload', generate: 'keyGenerate' } as const;");
        expect(requestForm).toContain("{tab !== 'kem' && <FieldHint className=\"mt-2\">{REQUEST_FIELD_EXPLANATIONS[KEY_TAB_EXPLANATION[tab]].text}</FieldHint>}");
        // No filled segment drawn as a tab.
        expect(requestForm).not.toContain('TAB_ACTIVE');
    });

    it('is the same form on both sides of the console', () => {
        expect(read('pages/IssueCertificate.tsx')).toContain('CertificateRequestForm');
        expect(read('pages/self/RequestCertificate.tsx')).toContain('CertificateRequestForm');
    });

    it('gives one to the fields of the New certificate authority panel that were agreed', () => {
        const fields: Array<[keyof typeof NEW_CA_FIELD_EXPLANATIONS, string]> = [
            ['space', 'new-ca-space'], ['commonName', 'new-ca-common-name'], ['keyAlgorithm', 'new-ca-key-algorithm'], ['keySize', 'new-ca-key-size'],
            ['validity', 'new-ca-validity'], ['label', 'new-ca-label'], ['parentCa', 'new-ca-parent'],
        ];
        for (const [key, id] of fields) {
            expect(caForm, key).toMatch(new RegExp(`<InfoField label="[^"]+"( name=\\{NEW_CA_FIELD_EXPLANATIONS\\.${key}\\.title\\})? htmlFor="${id}" info=\\{NEW_CA_FIELD_EXPLANATIONS\\.${key}\\.text\\}>`));
            expect(caForm.match(new RegExp(`\\bid="${id}"`, 'g')), id).toHaveLength(1);
        }
        for (const [key, state] of [['caType', 'caTypeInfo'], ['keyCeremony', 'ceremonyInfo']]) {
            expect(caForm, key).toContain(`<InfoButton name={NEW_CA_FIELD_EXPLANATIONS.${key}.title} open={${state}Open} onToggle={set${state[0].toUpperCase()}${state.slice(1)}Open} panelId={${state}Id} />`);
            expect(caForm, key).toContain(`<InfoPanel id={${state}Id} open={${state}Open}>{NEW_CA_FIELD_EXPLANATIONS.${key}.text}</InfoPanel>`);
        }
        // Every explanation written for the panel is shown by it, once.
        for (const key of Object.keys(NEW_CA_FIELD_EXPLANATIONS)) {
            expect(caForm.match(new RegExp(`NEW_CA_FIELD_EXPLANATIONS\\.${key}\\.text\\}`, 'g')), key).toHaveLength(1);
        }
    });

    it('names the (i) after the field where the label says more than the name', () => {
        // "Space *" would be read as "About Space star"; the name is the title of the explanation.
        for (const match of caForm.matchAll(/<InfoField label="([^"]+)"( name=\{[^}]+\})? /g)) {
            if (/[*(]/.test(match[1])) expect(match[2], match[1]).toBeDefined();
        }
    });

    it('takes every text from the one module, in whichever page uses the component', () => {
        const users = sourceFiles(adminSrc).map((path) => ({ path, text: readFrom(path) })).filter(({ text }) => /<Info(Field|Panel)\b/.test(text));
        // The New certificate authority panel; the request form shows its texts as hint lines instead.
        expect(users.length).toBeGreaterThanOrEqual(1);
        for (const { path, text } of users) {
            expect(text, path).toMatch(/import \{ (NEW_CA|REQUEST)_FIELD_EXPLANATIONS \} from '\.\.\/fieldExplanations';/);
            for (const match of text.matchAll(/<InfoField\b[^>]*?\binfo=(\{[^}]*\}|"[^"]*")/g)) {
                expect(match[1], path).toMatch(/^\{(NEW_CA|REQUEST)_FIELD_EXPLANATIONS\.\w+\.text\}$/);
            }
            for (const match of text.matchAll(/<InfoPanel\b[^>]*>([^<]*)<\/InfoPanel>/g)) {
                expect(match[1], path).toMatch(/_FIELD_EXPLANATIONS(\.\w+|\[\w+\])\.text\}$/);
            }
        }
    });
});
