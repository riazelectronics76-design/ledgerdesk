# LedgerDesk Security Specification

## 1. Data Invariants
1. Every document in `businessSettings`, `clients`, `catalogItems`, `invoices`, `invoices/{invoiceId}/items`, and `invoices/{invoiceId}/payments` belongs strictly to one authenticated, email-verified `ownerId == request.auth.uid`.
2. `businessSettings/{ownerId}` path ID must equal `request.auth.uid` and `ownerId` inside the payload.
3. No unauthenticated or cross-tenant reads (`get` or `list`) are permitted anywhere, protecting client PII (`email`, `phone`, `address`, `taxId`) and financial records.
4. Every invoice `create` must verify that `clientId` exists in `/clients/{clientId}` and belongs to `request.auth.uid`.
5. Every `items` and `payments` subcollection operation must verify parent invoice ownership via `get()` (Master Gate).
6. Once an invoice reaches `status == 'void'`, it is terminally locked: no updates to the invoice header or writes to its `items`/`payments` subcollections are permitted.
7. `ownerId` and `createdAt` are immutable after creation; `createdAt` and `updatedAt` must equal `request.time`.
8. Strict key allowlists (`hasAll` + `hasOnly` on create, `affectedKeys().hasOnly(...)` on update) reject shadow/ghost fields.

## 2. The "Dirty Dozen" Payloads (All Must Fail with PERMISSION_DENIED)
1. **Identity Spoofing on Client Create**: `{ "ownerId": "victim_uid", "name": "Fake Co", ... }` created by `attacker_uid`.
2. **Shadow Field Injection on Client Create**: Valid client fields + `{ "isAdmin": true }`.
3. **Unverified Email Write**: Valid `Client` create payload where `request.auth.token.email_verified == false`.
4. **Cross-Tenant Invoice Orphan**: Creating an invoice referencing a `clientId` owned by `victim_uid`.
5. **Path ID Poisoning**: Creating `/clients/<150-char-invalid-chars>` with invalid regex characters or length > 128.
6. **Client Timestamp Tampering**: Creating a client with `createdAt: "2020-01-01T00:00:00Z"` instead of `request.time`.
7. **Immutable Owner Rewrite on Update**: Updating a client to change `ownerId` from `userA` to `userB`.
8. **Value Poisoning on Invoice Update**: Updating `status` to `12345` or `total` to `"free"`.
9. **Terminal State Bypass**: Updating an invoice whose existing `status` is `'void'` back to `'draft'` or `'paid'`.
10. **Subcollection Master Gate Bypass**: Creating a payment under `/invoices/{victimInvoiceId}/payments/{payId}` with `ownerId: attacker_uid`.
11. **Oversized String DoW**: Setting `notes` on an invoice to a 5,000-character string (limit: 1,000).
12. **Blanket List Query Scraping**: Running `getDocs(collection(db, 'clients'))` without `where('ownerId', '==', auth.uid)`.
