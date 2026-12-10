import 'dotenv/config';
import express from 'express';
import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { createServer as createViteServer } from 'vite';
import { runVisionAgent } from './server/agents/visionAgent.ts';
import { runMatchingAgent } from './server/agents/matchingAgent.ts';
import {
  generateVerificationQuestions,
  evaluateClaimAnswers,
} from './server/agents/verificationAgent.ts';
import { runCoordinatorAgent } from './server/agents/coordinatorAgent.ts';
import { extractGeminiError } from './server/agents/geminiClient.ts';
import {
  BOOTSTRAP_SUPER_ADMIN_EMAIL,
  evaluateAdminAccessPolicy,
  getRbacGrantByEmail,
  isAdminRole,
  isCollegeHeadRole,
  listRbacGrants,
  makeEmailInviteId,
  requireAdminManager,
  requireAuth,
  requireCollegeAdmin,
  syncRbacGrants,
  upsertRbacGrant,
  type AuthedRequest,
  type ServerRbacGrant,
} from './server/auth/rbacMiddleware.ts';
import {
  createOtpChallenge,
  emailMatchesInstitutionDomain,
  getAdminApplicationByUid,
  getInstitutionById,
  isOtpVerifiedForUser,
  listAdminApplications,
  listInstitutions,
  listStaffRegistryForInstitution,
  registerStaffRegistryEntry,
  updateApplicationStatus,
  upsertAdminApplication,
  upsertInstitution,
  verifyOtpChallenge,
  verifyStaffAgainstRegistry,
} from './server/auth/portalService.ts';
import type { AdminApplicationProfile, UserRole } from './src/types.ts';

const PORT = 3000;
const UPLOADS_DIR = path.resolve(process.cwd(), 'uploads');
fs.mkdirSync(UPLOADS_DIR, { recursive: true });

async function startServer() {
  const app = express();

  app.disable('x-powered-by');
  app.use(express.json({ limit: '8mb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      status: 'ok',
      geminiConfigured: Boolean(
        process.env.GEMINI_API_KEY && process.env.GEMINI_API_KEY !== 'MY_GEMINI_API_KEY'
      ),
    });
  });

  // --- Institutional Registry (Public Read of Registered Campuses Only) ---
  app.get('/api/admin-portal/institutions', (_req, res) => {
    return res.json({ institutions: listInstitutions() });
  });

  app.post('/api/admin-portal/institutions', requireAuth, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    if (caller.role !== 'super_admin') {
      return res.status(403).json({
        error: 'Access Denied: Only a verified Super Admin can register or modify institutions.',
      });
    }
    const { id, name, officialDomains, campus, verificationStatus, authorizedRepresentatives } =
      req.body as {
        id?: string;
        name?: string;
        officialDomains?: string[];
        campus?: string;
        verificationStatus?: 'verified' | 'pending' | 'suspended';
        authorizedRepresentatives?: string[];
      };

    if (!name || name.trim().length < 2 || !campus || campus.trim().length < 2) {
      return res.status(400).json({ error: 'Official college name and campus are required.' });
    }
    const domains = Array.isArray(officialDomains)
      ? officialDomains.map((d) => String(d).trim().toLowerCase()).filter(Boolean)
      : [];
    if (domains.length === 0) {
      return res.status(400).json({ error: 'At least one official email domain is required.' });
    }

    const instId =
      typeof id === 'string' && /^[a-zA-Z0-9_\-]+$/.test(id.trim())
        ? id.trim()
        : `inst_${name
            .trim()
            .toLowerCase()
            .replace(/[^a-z0-9]+/g, '_')
            .replace(/^_|_$/g, '')
            .slice(0, 48)}`;

    const existing = getInstitutionById(instId);
    const now = new Date().toISOString();
    const saved = upsertInstitution({
      id: instId,
      name: name.trim().slice(0, 160),
      officialDomains: domains.slice(0, 15),
      campus: campus.trim().slice(0, 140),
      verificationStatus:
        verificationStatus === 'pending' || verificationStatus === 'suspended'
          ? verificationStatus
          : 'verified',
      authorizedRepresentatives: Array.isArray(authorizedRepresentatives)
        ? authorizedRepresentatives.map((r) => String(r).trim()).filter(Boolean).slice(0, 20)
        : existing?.authorizedRepresentatives || [],
      createdByUid: existing?.createdByUid || caller.uid,
      createdAt: existing?.createdAt || now,
      updatedAt: now,
    });

    return res.json({ institution: saved });
  });

  // --- Staff Email OTP Verification ---
  app.post('/api/admin-portal/otp/send', requireAuth, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    const { institutionId } = req.body as { institutionId?: string };
    if (!institutionId) {
      return res.status(400).json({ error: 'Please select a registered college institution.' });
    }
    const institution = getInstitutionById(institutionId);
    if (!institution) {
      return res.status(404).json({ error: 'Selected college institution was not found.' });
    }
    if (institution.verificationStatus !== 'verified') {
      return res.status(403).json({
        error: `Institution '${institution.name}' is currently '${institution.verificationStatus}' and cannot verify staff.`,
      });
    }
    if (
      caller.role !== 'super_admin' &&
      !emailMatchesInstitutionDomain(caller.email, institution)
    ) {
      return res.status(403).json({
        error: `Official college email domain required. '${caller.email}' does not match ${institution.officialDomains.map((d) => `@${d}`).join(', ')}.`,
      });
    }

    const challenge = await createOtpChallenge({
      uid: caller.uid,
      email: caller.email,
      institutionId: institution.id,
    });
    return res.json(challenge);
  });

  app.post('/api/admin-portal/otp/verify', requireAuth, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    const { otp } = req.body as { otp?: string };
    if (!otp || typeof otp !== 'string' || !/^\d{6}$/.test(otp.trim())) {
      return res.status(400).json({ error: 'Enter the 6-digit verification OTP code.' });
    }
    const result = verifyOtpChallenge({
      uid: caller.uid,
      email: caller.email,
      code: otp.trim(),
    });
    if (!result.ok) {
      return res.status(403).json({ verified: false, error: result.error });
    }
    return res.json({ verified: true, otpVerified: true });
  });

  // --- Staff Employment Verification & Institutional Access Request ---
  app.post('/api/admin-portal/verify-staff', requireAuth, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    const {
      fullName,
      staffId,
      designation,
      department,
      institutionId,
      campus,
      requestedRole,
    } = req.body as {
      fullName?: string;
      staffId?: string;
      designation?: string;
      department?: string;
      institutionId?: string;
      campus?: string;
      requestedRole?: string;
    };

    if (
      !fullName ||
      fullName.trim().length < 2 ||
      !staffId ||
      staffId.trim().length < 2 ||
      !designation ||
      designation.trim().length < 2 ||
      !department ||
      department.trim().length < 2 ||
      !institutionId
    ) {
      return res.status(400).json({
        error: 'Full name, Staff ID, designation, department, and institution are required.',
      });
    }

    const institution = getInstitutionById(institutionId);
    if (!institution) {
      return res.status(404).json({ error: 'Selected college institution was not found.' });
    }
    if (institution.verificationStatus !== 'verified') {
      return res.status(403).json({
        error: `Institution '${institution.name}' is currently '${institution.verificationStatus}'.`,
      });
    }

    if (
      caller.role !== 'super_admin' &&
      !emailMatchesInstitutionDomain(caller.email, institution)
    ) {
      return res.status(403).json({
        status: 'unverified',
        error: `Official college email ownership check failed for '${institution.name}'. Expected domain: ${institution.officialDomains.map((d) => `@${d}`).join(', ')}.`,
      });
    }

    if (!isOtpVerifiedForUser(caller.uid, caller.email)) {
      return res.status(403).json({
        status: 'verification_pending',
        error: 'Email OTP verification must be completed before submitting staff credentials.',
      });
    }

    const safeRole: 'authorized_staff' | 'hod' | 'college_head' =
      requestedRole === 'college_head' || requestedRole === 'hod'
        ? requestedRole
        : 'authorized_staff';

    const registryCheck = verifyStaffAgainstRegistry({
      institutionId: institution.id,
      staffId: staffId.trim(),
      email: caller.email,
      designation: designation.trim(),
      department: department.trim(),
    });

    const existingApp = getAdminApplicationByUid(caller.uid);
    if (existingApp?.status === 'suspended') {
      return res.status(403).json({
        status: 'suspended',
        error: 'This administrative account is suspended and cannot re-apply automatically.',
      });
    }

    // Never grant approved status from email or Staff ID alone — always require institutional approval
    const now = new Date().toISOString();
    const application: AdminApplicationProfile = {
      uid: caller.uid,
      fullName: fullName.trim().slice(0, 120),
      email: caller.email,
      staffId: staffId.trim().toUpperCase().slice(0, 64),
      designation: designation.trim().slice(0, 120),
      department: department.trim().slice(0, 120),
      institutionId: institution.id,
      institutionName: institution.name,
      campus: (campus && campus.trim()) || institution.campus,
      role: registryCheck.matchedEntry?.role || safeRole,
      status: 'awaiting_college_approval',
      emailVerified: caller.emailVerified,
      otpVerified: true,
      registryMatched: registryCheck.matched,
      canManageStaff: false,
      canApproveClaims: false,
      rejectionReason: registryCheck.matched ? undefined : registryCheck.mismatchReason,
      createdAt: existingApp?.createdAt || now,
      updatedAt: now,
    };

    upsertAdminApplication(application);

    return res.status(202).json({
      verified: registryCheck.matched,
      registryMatched: registryCheck.matched,
      mismatchReason: registryCheck.mismatchReason,
      accessRequestCreated: true,
      status: application.status,
      application,
      message: registryCheck.matched
        ? 'Identity, official email domain, OTP, and staff registry entry matched. Your account is now Awaiting College Approval from your College Head or Super Admin.'
        : 'Staff ID / details were not found in the pre-approved staff registry. An unverified access request has been queued for manual institutional review; administrative access remains blocked.',
    });
  });

  app.get('/api/admin-portal/status', requireAuth, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    const application = getAdminApplicationByUid(caller.uid);
    const verdict = evaluateAdminAccessPolicy(caller);
    return res.json({
      uid: caller.uid,
      email: caller.email,
      emailVerified: caller.emailVerified,
      role: caller.role,
      status: caller.status,
      institutionId: caller.institutionId,
      department: caller.department,
      designation: caller.designation,
      canManageAdmins: caller.canManageAdmins,
      canApproveClaims: caller.canApproveClaims,
      isApprovedAdmin: verdict.allowed,
      application,
    });
  });

  // --- Institutional Staff Registry & Approval Workflow (College Head / Super Admin) ---
  app.get(
    '/api/admin-portal/applications',
    requireAdminManager,
    async (req: AuthedRequest, res) => {
      const caller = req.caller!;
      const scopeInst =
        caller.role === 'super_admin'
          ? (req.query.institutionId as string | undefined)
          : caller.institutionId;
      if (caller.role !== 'super_admin' && !scopeInst) {
        return res.status(403).json({ error: 'Caller is not bound to a verified institution.' });
      }
      return res.json({
        applications: listAdminApplications(scopeInst),
      });
    }
  );

  app.post(
    '/api/admin-portal/applications/:targetUid/decision',
    requireAdminManager,
    async (req: AuthedRequest, res) => {
      const caller = req.caller!;
      const { targetUid } = req.params;
      const { decision, role, reason } = req.body as {
        decision?: 'approve' | 'reject' | 'suspend' | 'reactivate';
        role?: 'authorized_staff' | 'hod' | 'college_head';
        reason?: string;
      };

      const targetApp = getAdminApplicationByUid(targetUid);
      if (!targetApp) {
        return res.status(404).json({ error: 'Staff verification application not found.' });
      }
      if (caller.role !== 'super_admin' && targetApp.institutionId !== caller.institutionId) {
        return res.status(403).json({
          error: 'Cross-college authority violation: you can only review applications for your own institution.',
        });
      }
      if (role === 'college_head' && caller.role !== 'super_admin') {
        return res.status(403).json({
          error: 'Only a Super Admin can authorize or promote a College Head (Principal).',
        });
      }

      const nextRole: Exclude<UserRole, 'student'> =
        role === 'college_head' || role === 'hod' || role === 'authorized_staff'
          ? role
          : targetApp.role;

      if (decision === 'approve' || decision === 'reactivate') {
        const canManage = nextRole === 'college_head';
        const canApprove = nextRole === 'college_head' || nextRole === 'hod';
        const updated = updateApplicationStatus({
          targetUid,
          status: 'approved',
          role: nextRole,
          canManageStaff: canManage,
          canApproveClaims: canApprove,
          reviewedByUid: caller.uid,
          reviewedByEmail: caller.email,
        });
        const inviteId = makeEmailInviteId(targetApp.email);
        upsertRbacGrant({
          inviteId,
          uid: targetUid,
          email: targetApp.email,
          role: nextRole,
          institutionId: targetApp.institutionId,
          department: targetApp.department,
          designation: targetApp.designation,
          staffId: targetApp.staffId,
          status: 'approved',
          canManageAdmins: canManage,
          canApproveClaims: canApprove,
          active: true,
          grantedByUid: caller.uid,
          grantedByEmail: caller.email,
          updatedAt: new Date().toISOString(),
        });
        return res.json({ success: true, application: updated, inviteId });
      }

      if (decision === 'reject' || decision === 'suspend') {
        const nextStatus = decision === 'suspend' ? 'suspended' : 'rejected';
        const updated = updateApplicationStatus({
          targetUid,
          status: nextStatus,
          rejectionReason:
            typeof reason === 'string' && reason.trim()
              ? reason.trim().slice(0, 400)
              : `Account ${nextStatus} by institutional authority.`,
          canManageStaff: false,
          canApproveClaims: false,
          reviewedByUid: caller.uid,
          reviewedByEmail: caller.email,
        });
        const inviteId = makeEmailInviteId(targetApp.email);
        upsertRbacGrant({
          inviteId,
          uid: targetUid,
          email: targetApp.email,
          role: targetApp.role,
          institutionId: targetApp.institutionId,
          department: targetApp.department,
          designation: targetApp.designation,
          status: nextStatus,
          canManageAdmins: false,
          canApproveClaims: false,
          active: false,
          grantedByUid: caller.uid,
          grantedByEmail: caller.email,
          updatedAt: new Date().toISOString(),
        });
        return res.json({ success: true, application: updated });
      }

      return res.status(400).json({ error: 'Invalid decision type.' });
    }
  );

  app.get(
    '/api/admin-portal/staff-registry',
    requireAdminManager,
    async (req: AuthedRequest, res) => {
      const caller = req.caller!;
      const targetInst =
        caller.role === 'super_admin'
          ? (req.query.institutionId as string | undefined) || caller.institutionId
          : caller.institutionId;
      if (!targetInst) {
        return res.json({ staffRegistry: [] });
      }
      return res.json({
        staffRegistry: listStaffRegistryForInstitution(targetInst),
      });
    }
  );

  app.post(
    '/api/admin-portal/staff-registry',
    requireAdminManager,
    async (req: AuthedRequest, res) => {
      const caller = req.caller!;
      const { institutionId, staffId, fullName, email, designation, department, campus, role } =
        req.body as {
          institutionId?: string;
          staffId?: string;
          fullName?: string;
          email?: string;
          designation?: string;
          department?: string;
          campus?: string;
          role?: 'college_head' | 'hod' | 'authorized_staff';
        };

      const targetInst =
        caller.role === 'super_admin' ? institutionId || caller.institutionId : caller.institutionId;
      if (!targetInst) {
        return res.status(400).json({ error: 'Target institution ID is required.' });
      }
      if (caller.role !== 'super_admin' && institutionId && institutionId !== caller.institutionId) {
        return res.status(403).json({
          error: 'Cross-college violation: cannot register staff in another institution.',
        });
      }
      const inst = getInstitutionById(targetInst);
      if (!inst) {
        return res.status(404).json({ error: 'Institution not found.' });
      }
      if (role === 'college_head' && caller.role !== 'super_admin') {
        return res.status(403).json({
          error: 'Only Super Admin can register a College Head in the institutional staff registry.',
        });
      }
      if (!staffId || !fullName || !email || !designation || !department) {
        return res.status(400).json({
          error: 'Staff ID, full name, official email, designation, and department are required.',
        });
      }

      const entry = registerStaffRegistryEntry({
        institutionId: targetInst,
        staffId,
        fullName,
        email,
        designation,
        department,
        campus: campus || inst.campus,
        role: role === 'college_head' || role === 'hod' ? role : 'authorized_staff',
        approvedByUid: caller.uid,
      });

      const { staffIdHash: _omit, ...safeEntry } = entry;
      return res.json({ success: true, entry: safeEntry });
    }
  );

  // --- RBAC Session & Admin Portal Verification ---
  app.get('/api/auth/session', requireAuth, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    const verdict = evaluateAdminAccessPolicy(caller);
    return res.json({
      uid: caller.uid,
      email: caller.email,
      emailVerified: caller.emailVerified,
      role: caller.role,
      status: caller.status,
      institutionId: caller.institutionId,
      department: caller.department,
      designation: caller.designation,
      canManageAdmins: caller.canManageAdmins,
      canApproveClaims: caller.canApproveClaims,
      roleSource: caller.roleSource,
      isAdmin: verdict.allowed && isAdminRole(caller.role),
    });
  });

  app.post('/api/auth/admin-portal-verify', requireAuth, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    const verdict = evaluateAdminAccessPolicy(caller);
    if (!verdict.allowed) {
      return res.status(403).json({
        authorized: false,
        uid: caller.uid,
        email: caller.email,
        role: caller.role,
        status: caller.status,
        institutionId: caller.institutionId,
        error: verdict.reason || `Access Denied (${caller.status}).`,
      });
    }

    return res.json({
      authorized: true,
      uid: caller.uid,
      email: caller.email,
      role: caller.role,
      status: caller.status,
      institutionId: caller.institutionId,
      department: caller.department,
      designation: caller.designation,
      canManageAdmins: caller.canManageAdmins,
      canApproveClaims: caller.canApproveClaims,
      roleSource: caller.roleSource,
    });
  });

  // --- Protected Admin Authorization Gates ---
  app.get('/api/admin/overview', requireCollegeAdmin, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    return res.json({
      authorized: true,
      uid: caller.uid,
      email: caller.email,
      role: caller.role,
      status: caller.status,
      institutionId: caller.institutionId,
      department: caller.department,
      canManageAdmins: caller.canManageAdmins,
      canApproveClaims: caller.canApproveClaims,
    });
  });

  app.get('/api/admin/roles', requireAdminManager, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    const scopeInst =
      caller.role === 'super_admin'
        ? (req.query.institutionId as string | undefined)
        : caller.institutionId;
    return res.json({
      authorizedAdmins: listRbacGrants(scopeInst),
    });
  });

  app.post('/api/admin/roles/sync', requireAdminManager, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    const { grants } = req.body as { grants?: ServerRbacGrant[] };
    if (!Array.isArray(grants)) {
      return res.status(400).json({ error: 'Grants array is required.' });
    }
    const synced = syncRbacGrants(
      grants,
      caller.role === 'super_admin' ? undefined : caller.institutionId
    );
    return res.json({ success: true, synced });
  });

  app.post('/api/admin/roles/grant', requireAdminManager, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    const { email, role, canManageAdmins, department, institutionId, designation } = req.body as {
      email?: string;
      role?: string;
      canManageAdmins?: boolean;
      department?: string;
      institutionId?: string;
      designation?: string;
    };

    const normalizedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
    if (!normalizedEmail || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(normalizedEmail)) {
      return res.status(400).json({ error: 'A valid verified college email address is required.' });
    }
    if (normalizedEmail === BOOTSTRAP_SUPER_ADMIN_EMAIL) {
      return res.status(403).json({
        error: 'The primary bootstrap Super Admin account cannot be modified.',
      });
    }

    const targetRole: Exclude<UserRole, 'student'> =
      role === 'super_admin' ||
      role === 'college_head' ||
      role === 'hod' ||
      role === 'authorized_staff' ||
      role === 'college_admin'
        ? role
        : 'authorized_staff';

    if (targetRole === 'super_admin' && caller.role !== 'super_admin') {
      return res.status(403).json({
        error: 'Only a Super Admin can grant Super Admin privileges.',
      });
    }
    if (targetRole === 'college_head' && caller.role !== 'super_admin') {
      return res.status(403).json({
        error: 'Only a Super Admin can authorize the College Head for an institution.',
      });
    }

    const targetInst =
      caller.role === 'super_admin'
        ? institutionId || caller.institutionId || 'inst_oakridge_tech'
        : caller.institutionId;
    if (!targetInst) {
      return res.status(400).json({ error: 'Target institution ID is required.' });
    }
    if (caller.role !== 'super_admin' && institutionId && institutionId !== caller.institutionId) {
      return res.status(403).json({
        error: 'Cross-college access blocked: cannot grant roles outside your institution.',
      });
    }

    const grantManagePermission =
      targetRole === 'super_admin' || targetRole === 'college_head'
        ? true
        : Boolean(canManageAdmins);
    const grantApproveClaims =
      targetRole === 'super_admin' ||
      targetRole === 'college_head' ||
      targetRole === 'college_admin' ||
      targetRole === 'hod';

    const safeDepartment =
      typeof department === 'string' && department.trim().length >= 2
        ? department.trim().slice(0, 120)
        : 'Campus Security & Lost-and-Found';

    const inviteId = makeEmailInviteId(normalizedEmail);
    upsertRbacGrant({
      inviteId,
      email: normalizedEmail,
      role: targetRole,
      institutionId: targetInst,
      department: safeDepartment,
      designation: designation || targetRole,
      status: 'approved',
      canManageAdmins: grantManagePermission,
      canApproveClaims: grantApproveClaims,
      active: true,
      grantedByUid: caller.uid,
      grantedByEmail: caller.email,
      updatedAt: new Date().toISOString(),
    });

    return res.json({
      success: true,
      inviteId,
      email: normalizedEmail,
      role: targetRole,
      institutionId: targetInst,
      canManageAdmins: grantManagePermission,
      canApproveClaims: grantApproveClaims,
    });
  });

  app.post('/api/admin/roles/revoke', requireAdminManager, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    const { email, inviteId: rawInviteId, status } = req.body as {
      email?: string;
      inviteId?: string;
      status?: 'suspended' | 'rejected';
    };

    const normalizedEmail = typeof email === 'string' ? email.trim().toLowerCase() : '';
    const inviteId =
      typeof rawInviteId === 'string' && rawInviteId.trim()
        ? rawInviteId.trim()
        : makeEmailInviteId(normalizedEmail);

    if (!inviteId || !normalizedEmail) {
      return res.status(400).json({ error: 'Target admin email and invite ID are required.' });
    }
    if (normalizedEmail === BOOTSTRAP_SUPER_ADMIN_EMAIL) {
      return res.status(403).json({
        error: 'The primary bootstrap Super Admin cannot be revoked.',
      });
    }

    const existing = getRbacGrantByEmail(normalizedEmail);
    if (existing?.role === 'super_admin' && caller.role !== 'super_admin') {
      return res.status(403).json({
        error: 'Only a Super Admin can revoke another Super Admin.',
      });
    }
    if (
      caller.role !== 'super_admin' &&
      existing?.institutionId &&
      existing.institutionId !== caller.institutionId
    ) {
      return res.status(403).json({
        error: 'Cross-college access blocked: cannot revoke administrators of another institution.',
      });
    }

    upsertRbacGrant({
      inviteId,
      email: normalizedEmail,
      role: existing?.role || 'authorized_staff',
      institutionId: existing?.institutionId || caller.institutionId,
      department: existing?.department || 'Suspended',
      status: status === 'rejected' ? 'rejected' : 'suspended',
      canManageAdmins: false,
      canApproveClaims: false,
      active: false,
      grantedByUid: caller.uid,
      grantedByEmail: caller.email,
      updatedAt: new Date().toISOString(),
    });

    return res.json({ success: true, inviteId, email: normalizedEmail });
  });

  app.get('/api/admin/audit-logs', requireCollegeAdmin, async (req: AuthedRequest, res) => {
    const caller = req.caller!;
    if (!isCollegeHeadRole(caller.role)) {
      return res.status(403).json({
        error: 'Access Denied: Only a College Head or Super Admin may inspect audit logs.',
      });
    }
    return res.json({
      authorized: true,
      uid: caller.uid,
      email: caller.email,
      role: caller.role,
      institutionId: caller.institutionId,
    });
  });

  app.post('/api/admin/audit-log', requireCollegeAdmin, async (req: AuthedRequest, res) => {
    const { action, summary } = req.body as {
      action?: string;
      summary?: string;
    };
    const allowedActions = [
      'CLAIM_APPROVED',
      'CLAIM_REJECTED',
      'VERIFICATION_AUDIT_RUN',
      'ADMIN_LOGIN_VERIFIED',
      'ADMIN_APPROVED',
      'ADMIN_REJECTED',
      'ADMIN_SUSPENDED',
      'INSTITUTION_REGISTERED',
    ];
    if (!action || !allowedActions.includes(action) || !summary || summary.trim().length < 3) {
      return res.status(400).json({ error: 'Valid audit action and summary are required.' });
    }
    return res.json({ success: true });
  });

  // Safe image upload endpoint (used alongside or fallback for Firebase Storage)
  app.post('/api/uploads', (req, res) => {
    try {
      const { dataUrl } = req.body as { dataUrl?: unknown };
      if (typeof dataUrl !== 'string') {
        return res.status(400).json({ error: 'Invalid image payload.' });
      }
      const match = dataUrl.match(/^data:(image\/(?:jpeg|png|webp));base64,([A-Za-z0-9+/=]+)$/);
      if (!match) {
        return res.status(400).json({ error: 'Only JPEG, PNG, or WebP images are supported.' });
      }
      const [, mimeType, base64Body] = match;
      const buffer = Buffer.from(base64Body, 'base64');
      if (buffer.length === 0 || buffer.length > 5 * 1024 * 1024) {
        return res.status(400).json({ error: 'Image must be under 5MB.' });
      }

      const ext = mimeType === 'image/png' ? 'png' : mimeType === 'image/webp' ? 'webp' : 'jpg';
      const filename = `item_${Date.now()}_${crypto.randomBytes(6).toString('hex')}.${ext}`;
      const targetPath = path.resolve(UPLOADS_DIR, filename);
      if (!targetPath.startsWith(UPLOADS_DIR + path.sep)) {
        return res.status(400).json({ error: 'Invalid upload destination.' });
      }
      fs.writeFileSync(targetPath, buffer);
      return res.json({ url: `/api/uploads/${filename}` });
    } catch (err) {
      return res.status(500).json({
        error: err instanceof Error ? err.message : 'Failed to store uploaded image.',
      });
    }
  });

  app.get('/api/uploads/:filename', (req, res) => {
    const safeName = path.basename(req.params.filename || '');
    if (!/^[a-zA-Z0-9_.\-]+$/.test(safeName)) {
      return res.status(400).json({ error: 'Invalid filename.' });
    }
    const targetPath = path.resolve(UPLOADS_DIR, safeName);
    if (!targetPath.startsWith(UPLOADS_DIR + path.sep) || !fs.existsSync(targetPath)) {
      return res.status(404).json({ error: 'Image not found.' });
    }
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.sendFile(targetPath);
  });

  // Download clean source archive (<10MB)
  app.get('/api/download-source', (_req, res) => {
    const zipPath = path.resolve(process.cwd(), 'findmate-ai-source.zip');
    if (!fs.existsSync(zipPath)) {
      return res.status(404).json({ error: 'Source archive not found.' });
    }
    res.setHeader('Content-Type', 'application/zip');
    res.setHeader('Content-Disposition', 'attachment; filename="findmate-ai-source.zip"');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    return res.sendFile(zipPath);
  });

  // Agent 1: Gemini Vision Agent
  app.post('/api/agents/vision', async (req, res) => {
    try {
      const { imageInput, userTitle, userDescription, reportKind } = req.body as {
        imageInput?: string;
        userTitle?: string;
        userDescription?: string;
        reportKind?: 'lost' | 'found';
      };

      if (!imageInput || typeof imageInput !== 'string') {
        return res.status(400).json({ error: 'An item photograph is required for Vision analysis.' });
      }

      const analysis = await runVisionAgent({
        imageInput,
        userTitle: typeof userTitle === 'string' ? userTitle.slice(0, 140) : undefined,
        userDescription:
          typeof userDescription === 'string' ? userDescription.slice(0, 1500) : undefined,
        reportKind: reportKind === 'found' ? 'found' : 'lost',
      });

      return res.json({ analysis });
    } catch (err) {
      const parsed = extractGeminiError(err, 'Gemini Vision Agent failed.');
      console.warn('Vision Agent notice:', parsed.status, parsed.message);
      return res.status(parsed.status).json({ error: parsed.message });
    }
  });

  // Agent 2: Intelligent Matching Agent
  app.post('/api/agents/match', async (req, res) => {
    try {
      const { sourceReport, candidates } = req.body as {
        sourceReport?: any;
        candidates?: any[];
      };

      if (!sourceReport || !Array.isArray(candidates) || candidates.length === 0) {
        return res.status(400).json({ error: 'Source report and candidate reports are required.' });
      }

      const limitedCandidates = candidates.slice(0, 5);
      const results = await Promise.all(
        limitedCandidates.map((candidate) =>
          runMatchingAgent({ sourceReport, candidateReport: candidate })
        )
      );

      results.sort((a, b) => b.overallScore - a.overallScore);
      return res.json({ matches: results });
    } catch (err) {
      const parsed = extractGeminiError(err, 'Intelligent Matching Agent failed.');
      console.warn('Matching Agent notice:', parsed.status, parsed.message);
      return res.status(parsed.status).json({ error: parsed.message });
    }
  });

  // Agent 3A: Ownership Verification Agent — Generate Private Questions
  app.post('/api/agents/verify/questions', async (req, res) => {
    try {
      const { itemTitle, category, publicDescription, hiddenCharacteristics } = req.body as {
        itemTitle?: string;
        category?: string;
        publicDescription?: string;
        hiddenCharacteristics?: string;
      };

      if (!itemTitle || !hiddenCharacteristics) {
        return res
          .status(400)
          .json({ error: 'Item title and private hidden characteristics are required.' });
      }

      const result = await generateVerificationQuestions({
        itemTitle: itemTitle.slice(0, 140),
        category: (category || 'Other').slice(0, 60),
        publicDescription: (publicDescription || '').slice(0, 1500),
        hiddenCharacteristics: hiddenCharacteristics.slice(0, 1500),
      });

      return res.json(result);
    } catch (err) {
      const parsed = extractGeminiError(err, 'Verification Agent failed to create questions.');
      console.warn('Verification Question Agent notice:', parsed.status, parsed.message);
      return res.status(parsed.status).json({ error: parsed.message });
    }
  });

  // Agent 3B: Ownership Verification Agent — Evaluate Answers (Authenticated)
  app.post('/api/agents/verify/evaluate', requireAuth, async (req: AuthedRequest, res) => {
    try {
      const { itemTitle, hiddenCharacteristics, questions, claimantAnswers } = req.body as {
        itemTitle?: string;
        hiddenCharacteristics?: string;
        questions?: string[];
        claimantAnswers?: string[];
      };

      if (
        !itemTitle ||
        !hiddenCharacteristics ||
        !Array.isArray(questions) ||
        !Array.isArray(claimantAnswers)
      ) {
        return res.status(400).json({ error: 'Invalid verification evaluation payload.' });
      }

      const evaluation = await evaluateClaimAnswers({
        itemTitle: itemTitle.slice(0, 140),
        hiddenCharacteristics: hiddenCharacteristics.slice(0, 1500),
        questions: questions.slice(0, 5),
        claimantAnswers: claimantAnswers.slice(0, 5),
      });

      return res.json({ evaluation });
    } catch (err) {
      const parsed = extractGeminiError(err, 'Verification Evaluation Agent failed.');
      console.warn('Verification Evaluation Agent notice:', parsed.status, parsed.message);
      return res.status(parsed.status).json({ error: parsed.message });
    }
  });

  // Demo-only static case study evaluation endpoint (never accesses real Firestore records)
  app.post('/api/demo/verify/evaluate', async (req, res) => {
    try {
      const { itemTitle, hiddenCharacteristics, questions, claimantAnswers } = req.body as {
        itemTitle?: string;
        hiddenCharacteristics?: string;
        questions?: string[];
        claimantAnswers?: string[];
      };

      if (
        itemTitle !== 'Black Leather Wallet Found on Oak Table' ||
        !hiddenCharacteristics ||
        !Array.isArray(questions) ||
        !Array.isArray(claimantAnswers)
      ) {
        return res.status(403).json({ error: 'Endpoint restricted to interactive Case Study demo.' });
      }

      const evaluation = await evaluateClaimAnswers({
        itemTitle,
        hiddenCharacteristics: hiddenCharacteristics.slice(0, 1500),
        questions: questions.slice(0, 5),
        claimantAnswers: claimantAnswers.slice(0, 5),
      });

      return res.json({ evaluation });
    } catch (err) {
      const parsed = extractGeminiError(err, 'Demo Verification Evaluation Agent failed.');
      return res.status(parsed.status).json({ error: parsed.message });
    }
  });

  // Agent 4: Recovery Coordinator Agent
  app.post('/api/agents/coordinate', async (req, res) => {
    try {
      const { stage, itemTitle, location, matchScore, dropoffLocation } = req.body as {
        stage?:
          | 'match_found'
          | 'claim_submitted'
          | 'claim_approved'
          | 'claim_rejected'
          | 'item_recovered';
        itemTitle?: string;
        location?: string;
        matchScore?: number;
        dropoffLocation?: string;
      };

      if (!stage || !itemTitle || !location) {
        return res.status(400).json({ error: 'Stage, itemTitle, and location are required.' });
      }

      const coordination = await runCoordinatorAgent({
        stage,
        itemTitle: itemTitle.slice(0, 140),
        location: location.slice(0, 140),
        matchScore: typeof matchScore === 'number' ? matchScore : undefined,
        dropoffLocation:
          typeof dropoffLocation === 'string' ? dropoffLocation.slice(0, 200) : undefined,
      });

      return res.json({ coordination });
    } catch (err) {
      const parsed = extractGeminiError(err, 'Recovery Coordinator Agent failed.');
      console.warn('Recovery Coordinator Agent notice:', parsed.status, parsed.message);
      return res.status(parsed.status).json({ error: parsed.message });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distPath));
    app.get('*', (_req, res) => {
      res.sendFile(path.resolve(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`FindMate AI server listening on http://localhost:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start server:', err);
  process.exit(1);
});
