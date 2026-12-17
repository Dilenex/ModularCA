import { afterEach, describe, expect, it } from 'vitest';
import { PROTOCOL_LABELS, protocolActivityPath, protocolActivityTiles, readProtocolActivity } from '@adminui/pages/protocolActivity';

const answer = { since: '2026-12-15T18:30:45.123Z', hours: 24, est: 1500, scep: 0, cmp: 3, acme: 101, msae: 7 };

describe('System Health protocol activity', () => {
    const zone = process.env.TZ;
    afterEach(() => { if (zone === undefined) delete process.env.TZ; else process.env.TZ = zone; });

    it('asks the server to count the last 24 hours', () => {
        expect(protocolActivityPath()).toBe('/api/v1/admin/audit/protocol-activity?hours=24');
    });

    it('shows every count the server gives, past a hundred, in the card order', () => {
        const tiles = protocolActivityTiles(readProtocolActivity(answer));
        expect(tiles.map((t) => [t.label, t.count])).toEqual([['EST', 1500], ['SCEP', 0], ['CMP', 3], ['ACME', 101], ['MSAE', 7]]);
        expect(PROTOCOL_LABELS).toEqual(['EST', 'SCEP', 'CMP', 'ACME', 'MSAE']);
    });

    it('links each tile to its Audit Logs tab from the start of the period, in local time', () => {
        process.env.TZ = 'America/Denver';
        const tiles = protocolActivityTiles(readProtocolActivity(answer));
        expect(tiles[0].to).toBe('/audit?tab=EST&from=2026-12-15T11%3A30');
        expect(tiles[4].to).toBe('/audit?tab=MSAE&from=2026-12-15T11%3A30');
        process.env.TZ = 'UTC';
        expect(protocolActivityTiles(answer)[3].to).toBe('/audit?tab=ACME&from=2026-12-15T18%3A30');
    });

    it('refuses an answer with a count missing or not a number, so a failure is never shown as zero', () => {
        expect(() => readProtocolActivity(null)).toThrow();
        expect(() => readProtocolActivity({ ...answer, cmp: undefined })).toThrow(/CMP/);
        expect(() => readProtocolActivity({ ...answer, est: '5' })).toThrow(/EST/);
        expect(() => readProtocolActivity({ ...answer, since: 'soon' })).toThrow();
        expect(() => readProtocolActivity({ items: [] })).toThrow();
    });
});
