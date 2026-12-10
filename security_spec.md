# FindMate AI — College-Verified Administration Portal Security Specification

## 1. Multi-Tenant Institutional RBAC & Account Lifecycle Invariants

1. **6 Strict Administrative Account States**:
   - `unverified`: Newly enrolled staff without verified email ownership.
   - `verification_pending`: Email verified, awaiting 6-digit Email OTP & institutional staff employment verification.
   - `awaiting_college_approval`: Identity & staff credentials submitted, awaiting explicit approval from a verified `college_head` (same institution) or `super_admin`. Never auto-approved from email domain or Staff ID alone.
   - `approved`: Approved and active (`active == true` in `admins/{uid}`) — ONLY state permitted to access Admin Dashboard data and administrative API routes.
   - `rejected`: Denied by institutional authority; administrative access blocked (`403`).
   - `suspended`: Revoked or suspended by College Head or Super Admin; administrative access immediately blocked (`403`).

2. **5-Tier Campus Role Hierarchy**:
   - `student`: Default role locked on `users/{userId}` creation. Can submit lost/found reports (optionally tagged to a registered institution), view own/public reports, participate in own matches/claims, and receive notifications. Blocked from all admin portals, collections, and `/api/admin/*` routes.
   - `authorized_staff`: Approved campus staff scoped to one `institutionId`. Can view campus/assigned lost & found reports, run AI verification audits, and record physical handover (`handed_over`) of already-approved claims. Cannot approve claims or manage staff.
   - `hod`: Department Head scoped to `institutionId` + `department`. Can manage department records and approve/reject department claims. Cannot register institutions or promote `college_head`.
   - `college_head` (Principal / Director, plus legacy `college_admin` equivalence): Full administrative access to their registered `institutionId` only—approve/reject staff applications, manage `staffRegistry`, assign `authorized_staff`/`hod` roles, approve/reject claims, and inspect own-college `auditLogs`. Strictly isolated from all other institutions.
   - `super_admin`: Platform authority (`mittujammishetti@gmail.com` bootstrap or approved `super_admin` grant). Can register/verify/suspend institutions, authorize the first `college_head` per college, and inspect cross-college security and `auditLogs`.

3. **Zero-Trust Identity & Credential Handling**:
   - Never trust frontend-supplied roles or institution IDs (`req.headers` / `req.body.role` ignored). Express middleware verifies Firebase ID tokens + `email_verified === true` and checks Firestore `/admins/{uid}` + institutional scoping + server portal registry.
   - Never collect credentials for external college portals and never store plaintext passwords (Firebase Auth handles authentication; OTP challenges use `crypto.randomInt` + HMAC-SHA256 digests with TTL & attempt limits).
   - `/institutions/{institutionId}/staffRegistry` is strictly unreadable to students and non-head accounts to prevent Staff ID enumeration.

4. **Multi-Tenant Institutional Isolation**:
   - `lostReports`, `foundReports`, `matches`, `claims`, `adminApplications`, `admins`, `staffRegistry`, and college `auditLogs` enforce `existing().institutionId == adminDoc().institutionId` for non-Super-Admin admins.

## 2. Adversarial Security & RBAC Verification Scenarios

1. **Student Attempts Admin Dashboard / API Access**: Denied (`403 Forbidden` + `ADMIN_LOGIN_DENIED` audit log).
2. **Unverified Staff Email / Missing OTP**: Blocked in `verification_pending` (`403` on `/api/admin/*`).
3. **Fake or Mismatched Staff ID**: `/api/admin-portal/verify-staff` rejects forged Staff IDs (`registryMatched: false`), logs failed verification, and blocks dashboard access.
4. **Verified Staff Without Institutional Approval (`awaiting_college_approval`)**: Blocked from Admin Dashboard & `/api/admin/*`; displays live approval queue status.
5. **Approved College Admin (`college_head` / `hod` / `authorized_staff`)**: Granted scoped access strictly to their verified institution (`200 OK`).
6. **Suspended or Rejected Admin**: Immediately denied (`403 Forbidden`) even with a valid Firebase Auth token and old UI state.
7. **Cross-College Admin Isolation Breach**: Approved admin from Institution A requesting Institution B reports, claims, applications, or staff registry -> Denied (`403 Forbidden` + Firestore `PERMISSION_DENIED`).
8. **Self-Assigned Admin / Escalation**: Writing `role: "college_head"` or `status: "approved"` directly to `/users/{uid}` or `/adminApplications/{uid}` -> Denied by `firestore.rules`.
9. **Audit Log Immutability & Scoping**: `update`/`delete` on `/auditLogs/*` denied (`if false`); College Head of Institution A cannot list Institution B logs.
