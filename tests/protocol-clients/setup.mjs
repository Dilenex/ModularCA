// Sets the disposable instance up for the protocol clients, through the same admin API the console
// uses and with every check on: claims the first administrator's account, sets up an authenticator
// app, signs in with it, and steps up before each guarded call. Leaves one credential per protocol
// in /creds. No secret is printed: what is written to the log goes through redact().
//
// Node 24, no packages. run.sh starts it in a container; README.md describes the steps.

import { createHmac, randomBytes } from 'node:crypto';
import { chmodSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';

const ADMIN = 'superadmin';
const CSRF_COOKIE = '__Host-CSRF-TOKEN';
const TOTP_STEP_SECONDS = 30;
const SECRET_FIELDS = /("[A-Za-z]*(?:token|secret|password|recoverycodes|provisioninguri)"\s*:\s*)("(?:[^"\\]|\\.)*"|\[[^\]]*\])/gi;

const secrets = new Set();

/** Remembers a value so that redact() removes it wherever it turns up. */
function secret(value) {
    if (value) secrets.add(value);
    return value;
}

export function redact(text) {
    let out = String(text);
    for (const value of secrets) out = out.replaceAll(value, '[redacted]');
    return out
        .replace(/eyJ[\w-]+\.[\w-]+\.[\w-]+/g, '[redacted]')
        .replace(SECRET_FIELDS, '$1"[redacted]"');
}

const say = (text) => console.log(`  ${redact(text)}`);
const newSecret = () => secret(randomBytes(32).toString('base64url'));
const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

function base32Decode(text) {
    const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
    const bytes = [];
    let bits = 0;
    let value = 0;
    for (const char of text.replace(/=+$/, '').toUpperCase()) {
        const index = alphabet.indexOf(char);
        if (index < 0) throw new Error('the authenticator secret is not base32');
        value = ((value << 5) | index) & 0xfff;
        bits += 5;
        if (bits >= 8) {
            bits -= 8;
            bytes.push((value >> bits) & 0xff);
        }
    }
    return Buffer.from(bytes);
}

/** The RFC 6238 code of one time step: HMAC-SHA1, six digits. */
export function totp(base32Secret, step) {
    const counter = Buffer.alloc(8);
    counter.writeBigUInt64BE(BigInt(step));
    const mac = createHmac('sha1', base32Decode(base32Secret)).update(counter).digest();
    const number = mac.readUInt32BE(mac[19] & 0x0f) & 0x7fffffff;
    return String(number % 1_000_000).padStart(6, '0');
}

/** An authenticator app. The server accepts each code once, so every code is of a later step. */
class Authenticator {
    #secret;
    #lastStep = -1;

    constructor(base32Secret) {
        this.#secret = base32Secret;
    }

    async nextCode() {
        const now = () => Date.now() / 1000;
        if (Math.floor(now() / TOTP_STEP_SECONDS) <= this.#lastStep)
            await sleep(((this.#lastStep + 1) * TOTP_STEP_SECONDS - now()) * 1000 + 500);
        this.#lastStep = Math.floor(now() / TOTP_STEP_SECONDS);
        return totp(this.#secret, this.#lastStep);
    }
}

class Api {
    #base;
    #csrf = '';
    #accessToken = '';
    authenticator = null;

    constructor(base) {
        this.#base = base;
    }

    set accessToken(value) {
        this.#accessToken = secret(value);
    }

    async call(method, path, body, stepUpToken) {
        const headers = { Accept: 'application/json' };
        if (body !== undefined) headers['Content-Type'] = 'application/json';
        if (this.#accessToken) headers.Authorization = `Bearer ${this.#accessToken}`;
        if (this.#csrf) {
            headers.Cookie = `${CSRF_COOKIE}=${this.#csrf}`;
            headers['X-CSRF-Token'] = this.#csrf;
        }
        if (stepUpToken) headers['X-MFA-Token'] = stepUpToken;

        let response;
        try {
            response = await fetch(this.#base + path, {
                method,
                headers,
                body: body === undefined ? undefined : JSON.stringify(body),
                redirect: 'error',
                signal: AbortSignal.timeout(60_000),
            });
        } catch (error) {
            throw new Error(`${method} ${path}: no answer (${error.message}${error.cause ? `: ${error.cause.message}` : ''})`);
        }

        for (const cookie of response.headers.getSetCookie()) {
            const [pair] = cookie.split(';');
            if (pair.startsWith(`${CSRF_COOKIE}=`)) this.#csrf = secret(pair.slice(CSRF_COOKIE.length + 1));
        }
        const text = await response.text();
        if (!response.ok) throw new Error(`${method} ${path}: HTTP ${response.status}\n${text}`);
        try {
            return text ? JSON.parse(text) : null;
        } catch {
            throw new Error(`${method} ${path}: HTTP ${response.status} with a body that is not JSON\n${text.slice(0, 500)}`);
        }
    }

    /** A guarded call: one authenticator code buys one token, for this operation and target only. */
    async guarded(method, path, body, operation, targetId) {
        const stepUp = await this.call('POST', '/api/v1/auth/mfa/verify-stepup/totp', {
            code: await this.authenticator.nextCode(),
            operation,
            ...(targetId ? { targetId } : {}),
        });
        return this.call(method, path, body, secret(field(stepUp, 'mfaToken', 'the step-up answer')));
    }
}

/** A field the server must have sent. A missing one is reported by name, never by content. */
function field(object, name, where) {
    const value = object?.[name];
    if (value === undefined || value === null || value === '')
        throw new Error(`${where} has no "${name}" (it has: ${Object.keys(object ?? {}).join(', ') || 'nothing'})`);
    return value;
}

async function signIn(api) {
    const password = newSecret();
    await api.call('GET', '/api/v1/auth/login-banner');
    await api.call('POST', '/api/v1/auth/claim', {
        token: secret(readFileSync(process.env.CLAIM_TOKEN_FILE ?? '/admin/claim-token', 'utf8').trim()),
        newPassword: password,
        confirmNewPassword: password,
    });
    say(`claimed ${ADMIN} with the run's claim token and set a password`);

    const first = await api.call('POST', '/api/v1/auth/login', { username: ADMIN, password });
    if (first.mfaSetupRequired !== true)
        throw new Error('the first sign-in did not ask for a second factor to be set up, which an administrator must have');
    api.accessToken = field(first, 'token', 'the first sign-in answer');

    const setup = await api.call('POST', '/api/v1/auth/totp/setup', { deviceName: 'protocol-clients' });
    api.authenticator = new Authenticator(secret(field(setup, 'secret', 'the authenticator setup answer')));
    await api.call('POST', '/api/v1/auth/totp/verify-setup', { code: await api.authenticator.nextCode() });
    api.accessToken = '';
    say('set up an authenticator app, which ends the session it was set up in');

    const second = await api.call('POST', '/api/v1/auth/login', { username: ADMIN, password });
    if (second.requiresMfa !== true) throw new Error('the second sign-in did not ask for the second factor');
    const session = await api.call('POST', '/api/v1/auth/totp/verify', {
        mfaToken: secret(field(second, 'mfaToken', 'the second sign-in answer')),
        code: await api.authenticator.nextCode(),
    });
    api.accessToken = field(session, 'token', 'the session answer');
    secret(session.refreshToken);
    say('signed in with the password and a code');
}

/** The CA the clients use, checked to serve all three protocols. */
async function findCa(api, label) {
    const cas = await api.call('GET', '/api/v1/admin/authorities');
    const ca = cas.find((item) => item.label === label);
    if (!ca) throw new Error(`no CA is labeled "${label}" (found: ${cas.map((item) => item.label).join(', ')})`);
    if (!ca.issuing) throw new Error(`CA "${label}" does not issue: ${ca.notIssuing}`);

    const configs = await api.call('GET', `/api/v1/admin/protocol-configs/${ca.id}`);
    for (const protocol of ['EST', 'CMP', 'SCEP']) {
        const config = configs.find((item) => item.protocol === protocol);
        if (!config?.enabled) throw new Error(`${protocol} is ${config ? 'off' : 'not served'} on CA "${label}"`);
        say(`${protocol}: on, request profile "${config.requestProfileName}", certificate profile "${config.certProfileName}"`);
        for (const advisory of config.advisories ?? []) say(`${protocol} advisory: ${advisory.message}`);
    }
    return { ca, configs };
}

/** EST with HTTP Basic: off until an administrator turns it on, then open to accounts that may request. */
async function setUpEst(api, ca, host) {
    await api.guarded('PUT', `/api/v1/admin/protocol-configs/${ca.id}/EST`, { estHttpAuthEnabled: true },
        'update-protocol-config', ca.id);

    const groups = await api.call('GET', `/api/v1/admin/groups/by-ca/${ca.id}`);
    const requesters = groups.find((group) => group.templateName === 'Requester');
    if (!requesters) throw new Error(`CA "${ca.label}" has no Requester group`);

    const username = 'est-device.protocol.test';
    const password = newSecret();
    await api.guarded('POST', '/api/v1/admin/users', {
        username,
        email: 'est-device@protocol.test',
        password,
        firstName: 'EST',
        lastName: 'Device',
        groupIds: [requesters.id],
    }, 'create-user');
    say(`EST: HTTP Basic on, account ${username} in group "${requesters.name}"`);
    return { 'est.netrc': `machine ${host} login ${username} password ${password}\n` };
}

async function setUpCmp(api, configs) {
    const reference = 'cmp-device';
    const created = await api.guarded('POST', '/api/v1/admin/enrollment-tokens/cmp-secret', {
        referenceValue: reference,
        signingProfileId: configs.find((item) => item.protocol === 'CMP').signingProfileId,
        expiresInHours: 2,
        maxUses: 0,
        name: 'protocol-clients CMP',
    }, 'create-enrollment-secret');
    say(`CMP: shared secret created for reference ${reference}`);
    return { 'cmp.secret': secret(field(created, 'sharedSecret', 'the CMP secret answer')), 'cmp.ref': reference };
}

async function setUpScep(api, ca) {
    const created = await api.guarded('POST', '/api/v1/admin/enrollment-tokens', {
        protocol: 'SCEP',
        scope: 'Ca',
        scopeId: ca.id,
        expiresInHours: 2,
        maxUses: 1,
        name: 'protocol-clients SCEP',
    }, 'create-enrollment-secret');
    say('SCEP: challenge password created, good for one enrollment');
    return { 'scep.challenge': secret(field(created, 'token', 'the SCEP token answer')) };
}

function writeCredentials(directory, files) {
    mkdirSync(directory, { recursive: true });
    chmodSync(directory, 0o700);
    for (const [name, content] of Object.entries(files)) {
        writeFileSync(join(directory, name), content, { mode: 0o600 });
        chmodSync(join(directory, name), 0o600);
    }
}

async function main() {
    const base = process.env.BASE_URL;
    const label = process.env.CA_LABEL;
    if (!base || !label) throw new Error('BASE_URL and CA_LABEL must be set');

    const api = new Api(base);
    await signIn(api);
    const { ca, configs } = await findCa(api, label);
    writeCredentials(process.env.CREDENTIALS_DIR ?? '/creds', {
        ...await setUpEst(api, ca, new URL(base).hostname),
        ...await setUpCmp(api, configs),
        ...await setUpScep(api, ca),
    });
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
    main().catch((error) => {
        console.error(`FAIL  setup: ${redact(error.message)}`);
        process.exitCode = 1;
    });
}
