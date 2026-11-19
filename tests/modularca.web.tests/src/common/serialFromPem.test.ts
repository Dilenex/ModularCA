import { describe, expect, it } from 'vitest';
import { serialFromPem } from '@shared/serial';

/**
 * Certificates made with `openssl req -x509 -set_serial`, one per case; the serial each test
 * expects is what `openssl x509 -serial` prints for it, which is the form the server stores and
 * the certificate routes are keyed by.
 */
const firstOctetBelow10 = `-----BEGIN CERTIFICATE-----
MIIBkDCCATegAwIBAgIGAsBvEqs0MAoGCCqGSM49BAMCMCUxIzAhBgNVBAMMGnMw
MkMwNkYxMkFCMzQuZXhhbXBsZS50ZXN0MB4XDTI2MTExODE3MzEyMFoXDTM2MTEx
NTE3MzEyMFowJTEjMCEGA1UEAwwaczAyQzA2RjEyQUIzNC5leGFtcGxlLnRlc3Qw
WTATBgcqhkjOPQIBBggqhkjOPQMBBwNCAAQXEk+kteIu0C7XavueP4X/CxfFhmtP
YdYtnem1LnUXAQV9HF2pRktQ1gDhgVZfuScBFzjJ31U15PCsB2/uO2KOo1MwUTAd
BgNVHQ4EFgQUq2aevkokmQO8DMKQsLhWlT178powHwYDVR0jBBgwFoAUq2aevkok
mQO8DMKQsLhWlT178powDwYDVR0TAQH/BAUwAwEB/zAKBggqhkjOPQQDAgNHADBE
AiA58Fmzu5/x/Uq/6rbb+7U0oHlQZRNZL4kIf5kz4ttrVQIgZbkyIo7lfv6UB11+
87zyJ3Vur0/rGTA8KdnX0yUU23I=
-----END CERTIFICATE-----`;

const topBitSet = `-----BEGIN CERTIFICATE-----
MIIBgjCCASmgAwIBAgIEAP8BAjAKBggqhkjOPQQDAjAfMR0wGwYDVQQDDBRzRkYw
MTAyLmV4YW1wbGUudGVzdDAeFw0yNjExMTgxNzMxMjBaFw0zNjExMTUxNzMxMjBa
MB8xHTAbBgNVBAMMFHNGRjAxMDIuZXhhbXBsZS50ZXN0MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEFxJPpLXiLtAu12r7nj+F/wsXxYZrT2HWLZ3ptS51FwEFfRxd
qUZLUNYA4YFWX7knARc4yd9VNeTwrAdv7jtijqNTMFEwHQYDVR0OBBYEFKtmnr5K
JJkDvAzCkLC4VpU9e/KaMB8GA1UdIwQYMBaAFKtmnr5KJJkDvAzCkLC4VpU9e/Ka
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgSEsvL4Mu8i8CQrYV
CDiSDlHkBeH550yzXIBVXQyhvPoCIG468tAQSWf1yGNHoUe0K65blA4Hi5GGNXdJ
Xc1eYniw
-----END CERTIFICATE-----`;

const oneOctet = `-----BEGIN CERTIFICATE-----
MIIBeTCCAR6gAwIBAgIBCjAKBggqhkjOPQQDAjAbMRkwFwYDVQQDDBBzMEEuZXhh
bXBsZS50ZXN0MB4XDTI2MTExODE3MzEyMVoXDTM2MTExNTE3MzEyMVowGzEZMBcG
A1UEAwwQczBBLmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA
BBcST6S14i7QLtdq+54/hf8LF8WGa09h1i2d6bUudRcBBX0cXalGS1DWAOGBVl+5
JwEXOMnfVTXk8KwHb+47Yo6jUzBRMB0GA1UdDgQWBBSrZp6+SiSZA7wMwpCwuFaV
PXvymjAfBgNVHSMEGDAWgBSrZp6+SiSZA7wMwpCwuFaVPXvymjAPBgNVHRMBAf8E
BTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQC/LvOBdUPBix6ySxJE0qaGi1sXHm4J
ZyGCfVcBCF3j0wIhALlmYT2qvEJ7f4+JgoJm5IBzA0oE9I5Rw20T6HA3gKif
-----END CERTIFICATE-----`;

const twentyOctetsTopBitSet = `-----BEGIN CERTIFICATE-----
MIIB2DCCAX6gAwIBAgIVAI8eLTxLWml4h5altMPS4fABEiM0MAoGCCqGSM49BAMC
MEExPzA9BgNVBAMMNnM4RjFFMkQzQzRCNUE2OTc4ODc5NkE1QjRDM0QyRTFGMDAx
MTIyMzM0LmV4YW1wbGUudGVzdDAeFw0yNjExMTgxNzMxMjFaFw0zNjExMTUxNzMx
MjFaMEExPzA9BgNVBAMMNnM4RjFFMkQzQzRCNUE2OTc4ODc5NkE1QjRDM0QyRTFG
MDAxMTIyMzM0LmV4YW1wbGUudGVzdDBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IA
BBcST6S14i7QLtdq+54/hf8LF8WGa09h1i2d6bUudRcBBX0cXalGS1DWAOGBVl+5
JwEXOMnfVTXk8KwHb+47Yo6jUzBRMB0GA1UdDgQWBBSrZp6+SiSZA7wMwpCwuFaV
PXvymjAfBgNVHSMEGDAWgBSrZp6+SiSZA7wMwpCwuFaVPXvymjAPBgNVHRMBAf8E
BTADAQH/MAoGCCqGSM49BAMCA0gAMEUCIH/zhq4Cavs8/Wzp6yW8rz2+ezpzZCIs
Ua2E6C8jtr7uAiEA7fqlB99g9mX8bX49wkEDHE5j3H2QhE08Y5r0uZ/ulWk=
-----END CERTIFICATE-----`;

/** A PEM around the given DER octets. */
function pemOf(der: number[]): string {
    return `-----BEGIN CERTIFICATE-----\n${btoa(String.fromCharCode(...der))}\n-----END CERTIFICATE-----`;
}

describe('the serial read out of an issued certificate', () => {
    it('keeps the leading zero of a first octet below 0x10, which the minimal form of 0.4.5 dropped', () => {
        expect(serialFromPem(firstOctetBelow10)).toBe('02C06F12AB34');
        expect(serialFromPem(oneOctet)).toBe('0A');
    });

    it('leaves out the zero octet DER puts in front of a serial whose top bit is set', () => {
        expect(serialFromPem(topBitSet)).toBe('FF0102');
        expect(serialFromPem(twentyOctetsTopBitSet)).toBe('8F1E2D3C4B5A69788796A5B4C3D2E1F001122334');
    });

    it('reads a version 1 certificate, which has no version field in front of the serial', () => {
        // Certificate { tbsCertificate { serialNumber INTEGER 0x0A1B } }
        expect(serialFromPem(pemOf([0x30, 0x06, 0x30, 0x04, 0x02, 0x02, 0x0a, 0x1b]))).toBe('0A1B');
    });

    it('gives a serial of zero as one zero octet', () => {
        expect(serialFromPem(pemOf([0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00]))).toBe('00');
    });

    it('is null for anything that is not a certificate, so the page falls back to the request list', () => {
        expect(serialFromPem(undefined)).toBeNull();
        expect(serialFromPem(42)).toBeNull();
        expect(serialFromPem('')).toBeNull();
        expect(serialFromPem('not base64 at all !!')).toBeNull();
        // A SEQUENCE whose first element is not a SEQUENCE.
        expect(serialFromPem(pemOf([0x30, 0x03, 0x02, 0x01, 0x05]))).toBeNull();
        // A serial whose length runs past the end of the data.
        expect(serialFromPem(pemOf([0x30, 0x06, 0x30, 0x04, 0x02, 0x09, 0x0a, 0x1b]))).toBeNull();
    });
});
