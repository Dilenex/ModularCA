/**
 * What the fields that carry an (i) are for, as plain data: the one place these texts are written.
 *
 * A form shows a text underneath its field when the (i) beside the label is pressed (`InfoField`,
 * or `InfoButton` with `InfoPanel`, in shared/common's forms.tsx). Where a tour goes through the
 * same fields, its parts take their title and text from here too (tours/tourDefinitions.ts), so
 * the two cannot come to say different things. The test project fails when a tour part named
 * after a field here carries another text (fieldExplanations.test.ts).
 *
 * Which field gets one: a field that uses a PKI term, or whose choice has a consequence its label
 * does not show. Not every field.
 *
 * Writing one: 20 to 40 words, for an administrator who is not a PKI specialist. Say what the
 * field is, what choosing it decides, and whether it can be changed later when that is so. Name
 * the field as the form labels it. Do not repeat the hint under the field, which says what to
 * enter. Check every claim against the form and, where it is about the server, the code behind
 * it; the comment on each group says what its texts were checked against.
 */

export interface FieldExplanation {
    /** The field or option as the form labels it; the (i) is named "About {title}". */
    title: string;
    /** 20 to 40 words. */
    text: string;
}

/**
 * The request form (components/CertificateRequestForm.tsx), the same on both sides of the
 * console: the four fields of step 1 and the three ways step 2 takes a key. That form carries no
 * (i): each text is the hint line under its field, and under the key tabs for the chosen way.
 * These are also the parts of the Request Certificate stops of the tours.
 */
export const REQUEST_FIELD_EXPLANATIONS = {
    ca: {
        title: 'Certificate Authority',
        text: 'Certificate Authority is the CA that will sign the certificate. Machines that trust its root CA will trust the result. It comes first: the three profile lists under it offer only what goes with the chosen CA.',
    },
    requestProfile: {
        title: 'Request Profile',
        text: 'Request Profile sets the rules for the request itself: which names may be asked for, and whether someone must approve it before it is issued. A name outside these rules is refused.',
    },
    signingProfile: {
        title: 'Signing Profile',
        text: 'Signing Profile is the chosen CA’s own limit on what it signs: the key types, the signature algorithms and the longest lifetime it accepts. The list holds the signing profiles of that CA.',
    },
    certProfile: {
        title: 'Certificate Profile',
        text: 'Certificate Profile says what the certificate is for, such as a TLS server or a client, by setting its usages and its validity. Pick the one that matches where the certificate will be used.',
    },
    keyPaste: {
        title: 'Paste CSR',
        text: 'Paste CSR takes a certificate signing request as text. Make the request on the machine that will use the certificate: its private key then never leaves that machine, which is the safer way.',
    },
    keyUpload: {
        title: 'Upload CSR File',
        text: 'Upload CSR File takes the same kind of request from a .pem or .csr file. Use whichever of the two is easier: the result is the same, and the private key stays where the request was made.',
    },
    keyGenerate: {
        title: 'Generate Key Pair',
        text: 'Generate Key Pair has the CA make the key, for a device that cannot make a request itself. You choose an algorithm and size the profiles accept, and download the key and certificate in a password-protected file.',
    },
} as const satisfies Record<string, FieldExplanation>;

/**
 * The New certificate authority panel (pages/CaManagement.tsx). Checked against the panel itself
 * and against the server: AdminCaController (create-root, create-intermediate, the CA update),
 * CaCreationService, CaLabelRules, CaCreationAccess, EffectivePolicyResolver and
 * AdminKeyCeremonyController.
 */
export const NEW_CA_FIELD_EXPLANATIONS = {
    space: {
        title: 'Space',
        text: 'A space groups CAs under one policy and its own administrators. The space chosen here decides who may manage the new CA, and whether creating it takes a key ceremony that other people must approve.',
    },
    caType: {
        title: 'Root CA and Intermediate CA',
        text: 'A root CA signs its own certificate and is where a chain of trust starts; only a system administrator may create one. An intermediate CA is signed by a parent CA, which vouches for it.',
    },
    commonName: {
        title: 'Common Name',
        text: 'Common Name is the name written into the CA’s own certificate, and the name the console lists the CA under. No other CA of this instance may have it, not even a deleted one.',
    },
    keyAlgorithm: {
        title: 'Key Algorithm',
        text: 'Key Algorithm is the kind of key the CA signs with. Whatever checks a certificate from this CA has to support it, so compatibility matters most. Renewing the CA’s certificate keeps the same key.',
    },
    keySize: {
        title: 'Key Size',
        text: 'Key Size is how strong the CA’s key is: a number of bits for RSA, a curve for ECDSA. A larger RSA key takes longer to generate. A renewal keeps the key, and so its size.',
    },
    validity: {
        title: 'Validity',
        text: 'Validity is how many years the CA’s own certificate lasts. Nothing the CA issues is trusted after it ends. An intermediate’s is cut back to its parent’s expiry, and a CA certificate can be renewed later.',
    },
    label: {
        title: 'Label',
        text: 'Label is the short name used in the CA’s addresses, such as those of its CRL and its enrollment services. It takes lowercase letters, digits and hyphens, and is permanent: it cannot be changed once the CA is created.',
    },
    parentCa: {
        title: 'Parent CA',
        text: 'Parent CA is the root CA that signs the new intermediate’s certificate; an intermediate cannot sign another CA. Whoever trusts the parent trusts the new CA, whose certificate cannot run past the parent’s expiry.',
    },
    keyCeremony: {
        title: 'key ceremonies',
        text: 'A key ceremony is an approval step for creating a CA. Where the chosen scope requires one, submitting opens a ceremony and creates nothing yet: other people approve it, never the one who started it.',
    },
} as const satisfies Record<string, FieldExplanation>;

/** Every explanation shown behind an (i), for the checks that hold all of them to the same rules. */
export const ALL_FIELD_EXPLANATIONS: FieldExplanation[] = [
    ...Object.values(REQUEST_FIELD_EXPLANATIONS),
    ...Object.values(NEW_CA_FIELD_EXPLANATIONS),
];
