import type { ApiEndpoint } from '../../types';

const AUTH = 'Authorize (ca.manage on the template\'s CA)';
const MFA = { name: 'X-MFA-Token', type: 'string', required: false, description: 'Step-up MFA token from /api/v1/auth/mfa/verify-stepup. Required for this operation.' };
const BEARER = { name: 'Authorization', type: 'Bearer token', required: true, description: 'JWT access token from /api/v1/auth/login' };

const BODY = [
    { name: 'name', type: 'string', required: true, description: 'The name Windows clients see and name in their requests; unique.' },
    { name: 'description', type: 'string', required: false, description: 'Optional description.' },
    { name: 'caId', type: 'guid', required: true, description: 'The X.509 CA that issues under the template.' },
    { name: 'certProfileId', type: 'guid', required: true, description: 'A certificate profile in the CA\'s scope that is neither a CA profile nor an infrastructure profile.' },
    { name: 'signingProfileId', type: 'guid', required: true, description: 'A signing profile that issues from the CA\'s current certificate.' },
    { name: 'requestProfileId', type: 'guid', required: false, description: 'A request profile that is unbound or bound to the CA.' },
    { name: 'isEnabled', type: 'boolean', required: false, description: 'Default true. Every enabled template is offered to Windows clients.' },
    { name: 'msaeMachineType', type: 'boolean', required: false, description: 'Default true: a computer template; false for a user template.' },
    { name: 'msaeTemplateOid', type: 'string', required: false, description: 'The OID Windows knows the template by. Blank generates one, or on an update keeps the stored one.' },
    { name: 'msaeMajorVersion', type: 'integer', required: false, description: 'Left out keeps the stored version (100 for a new template). An update may raise it, which makes every holder enroll again; a lower one is refused.' },
    { name: 'msaeMinorVersion', type: 'integer', required: false, description: 'Read on create only (default 0); an update raises it whenever what the template issues changes.' },
    { name: 'offerToWindows', type: 'boolean', required: false, description: 'No longer read. False on an enabled template is refused with 400 MCA-CFG-038; send isEnabled false to keep a template from Windows.' },
];

const REFUSALS = 'Refused with 400 when the signing profile does not issue from the CA or the certificate profile is a CA profile or the request profile is bound to another CA (MCA-CFG-037), the certificate profile is outside the CA\'s scope (MCA-CFG-019) or an infrastructure profile (MCA-CFG-025), the OID has an arc Windows cannot read, or offerToWindows is false on an enabled template (MCA-CFG-038).';

export const adminTemplates: ApiEndpoint[] = [
    {
        method: 'GET',
        path: '/api/v1/admin/templates',
        summary: 'List the certificate templates of the CAs the caller manages.',
        auth: 'Authorize (ca.manage on any CA)',
        category: 'Admin Templates',
        headers: [BEARER],
        queryParams: [
            { name: 'caId', type: 'guid', required: false, description: 'Only the templates of this CA.' },
            { name: 'spaceId', type: 'guid', required: false, description: 'Only the templates of this space\'s CAs.' },
        ],
        responseDescription: 'Array of certificate templates with the CA and profile names, the OID, the version, the kind, and offeredToWindows (true when enabled).',
        notes: 'Since 0.4.7 a caller with ca.manage on a CA sees that CA\'s templates; a system operator sees every CA\'s. An enabled template made without an OID before 0.4.7 is not offered to Windows (offeredToWindows false) until it is saved; a request that names it is still answered.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/templates/{id}',
        summary: 'Get a certificate template by ID.',
        auth: AUTH,
        category: 'Admin Templates',
        headers: [BEARER],
        responseDescription: 'Template details. 404 for a template of a CA the caller does not manage.',
    },
    {
        method: 'GET',
        path: '/api/v1/admin/templates/by-name/{name}',
        summary: 'Look up a certificate template by name.',
        auth: AUTH,
        category: 'Admin Templates',
        headers: [BEARER],
        responseDescription: 'Template details. 404 for a template of a CA the caller does not manage.',
    },
    {
        method: 'POST',
        path: '/api/v1/admin/templates',
        summary: 'Create a certificate template.',
        auth: 'Authorize (ca.manage on the CA in the body)',
        category: 'Admin Templates',
        headers: [BEARER, MFA],
        requestBody: BODY,
        responseDescription: 'Created template, with the OID it is offered under.',
        notes: `Step-up operation create-certificate-template. 403 without ca.manage on the CA. ${REFUSALS}`,
    },
    {
        method: 'PUT',
        path: '/api/v1/admin/templates/{id}',
        summary: 'Update a certificate template.',
        auth: 'Authorize (ca.manage on the template\'s CA, and on the CA in the body when it is another)',
        category: 'Admin Templates',
        headers: [BEARER, { ...MFA, description: 'Step-up MFA token for update-certificate-template, issued for the template id. Required for this operation.' }],
        requestBody: BODY,
        responseDescription: 'Updated template.',
        notes: `The template keeps its OID unless the body names another; a changed name, CA, profile or kind raises the minor version. 404 for an unknown template. ${REFUSALS}`,
    },
    {
        method: 'DELETE',
        path: '/api/v1/admin/templates/{id}',
        summary: 'Delete a certificate template.',
        auth: AUTH,
        category: 'Admin Templates',
        headers: [BEARER, { ...MFA, description: 'Step-up MFA token for delete-certificate-template, issued for the template id. Required for this operation.' }],
        responseDescription: '204 No Content.',
    },
];
