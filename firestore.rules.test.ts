/**
 * LedgerDesk Firestore Security Rules — Dirty Dozen Test Matrix
 * Documents expected PERMISSION_DENIED outcomes matching security_spec.md and firestore.rules.
 */

export interface SecurityTestCase {
  id: number;
  name: string;
  operation: 'create' | 'update' | 'delete' | 'get' | 'list';
  path: string;
  expectedResult: 'PERMISSION_DENIED';
  guardTriggered: string;
  payload?: Record<string, unknown>;
}

export const DIRTY_DOZEN_CASES: SecurityTestCase[] = [
  {
    id: 1,
    name: 'Identity Spoofing on Client Create',
    operation: 'create',
    path: 'clients/cli_spoof',
    expectedResult: 'PERMISSION_DENIED',
    guardTriggered: 'isValidClient: data.ownerId == request.auth.uid',
    payload: { ownerId: 'victim_uid', name: 'Fake Co' },
  },
  {
    id: 2,
    name: 'Shadow Field Injection on Client Create',
    operation: 'create',
    path: 'clients/cli_shadow',
    expectedResult: 'PERMISSION_DENIED',
    guardTriggered: 'hasOnly exact allowlist rejects unknown isAdmin key',
    payload: { ownerId: 'attacker_uid', name: 'Shadow Co', isAdmin: true },
  },
  {
    id: 3,
    name: 'Unverified Email Write',
    operation: 'create',
    path: 'clients/cli_unverified',
    expectedResult: 'PERMISSION_DENIED',
    guardTriggered: 'isVerifiedUser: request.auth.token.email_verified == true',
  },
  {
    id: 4,
    name: 'Cross-Tenant Invoice Orphan',
    operation: 'create',
    path: 'invoices/inv_orphan',
    expectedResult: 'PERMISSION_DENIED',
    guardTriggered: 'exists & get(/clients/$(clientId)).data.ownerId == request.auth.uid',
    payload: { clientId: 'victim_client_id' },
  },
  {
    id: 5,
    name: 'Path ID Poisoning',
    operation: 'create',
    path: `clients/${'bad!'.repeat(40)}`,
    expectedResult: 'PERMISSION_DENIED',
    guardTriggered: 'isValidId: length <= 128 && ^[a-zA-Z0-9_\\-]+$',
  },
  {
    id: 6,
    name: 'Client Timestamp Tampering',
    operation: 'create',
    path: 'clients/cli_time',
    expectedResult: 'PERMISSION_DENIED',
    guardTriggered: 'incoming().createdAt == request.time',
    payload: { createdAt: '2020-01-01T00:00:00Z' },
  },
  {
    id: 7,
    name: 'Immutable Owner Rewrite on Update',
    operation: 'update',
    path: 'clients/cli_owned',
    expectedResult: 'PERMISSION_DENIED',
    guardTriggered: 'incoming().ownerId == existing().ownerId',
    payload: { ownerId: 'other_user_uid' },
  },
  {
    id: 8,
    name: 'Value Poisoning on Invoice Update',
    operation: 'update',
    path: 'invoices/inv_owned',
    expectedResult: 'PERMISSION_DENIED',
    guardTriggered: 'isValidInvoice: status enum & numeric bounds',
    payload: { status: 12345, total: 'free' },
  },
  {
    id: 9,
    name: 'Terminal State Bypass on Voided Invoice',
    operation: 'update',
    path: 'invoices/inv_voided',
    expectedResult: 'PERMISSION_DENIED',
    guardTriggered: "existing().status != 'void'",
    payload: { status: 'draft' },
  },
  {
    id: 10,
    name: 'Subcollection Master Gate Bypass',
    operation: 'create',
    path: 'invoices/victim_inv/payments/pay_1',
    expectedResult: 'PERMISSION_DENIED',
    guardTriggered: 'get(/invoices/$(invoiceId)).data.ownerId == request.auth.uid',
    payload: { ownerId: 'attacker_uid', amount: 50 },
  },
  {
    id: 11,
    name: 'Oversized String Denial-of-Wallet',
    operation: 'update',
    path: 'invoices/inv_owned',
    expectedResult: 'PERMISSION_DENIED',
    guardTriggered: 'data.notes.size() <= 1000',
    payload: { notes: 'x'.repeat(5000) },
  },
  {
    id: 12,
    name: 'Blanket List Query Scraping',
    operation: 'list',
    path: 'clients',
    expectedResult: 'PERMISSION_DENIED',
    guardTriggered: 'allow list: if isSignedIn() && existing().ownerId == request.auth.uid',
  },
];
