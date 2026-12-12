"use client";

import React, { useEffect, useState } from "react";
import {
  Building2,
  FolderKanban,
  Users,
  Key,
  Globe,
  Shield,
  Cpu,
  BarChart3,
  Plus,
  RefreshCw,
  Trash2,
  RotateCw,
  Copy,
  CheckCircle2,
  AlertCircle,
  AlertTriangle,
  Power,
  Ban,
} from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { api } from "@/lib/api";

type ProjectTab = "analytics" | "credentials" | "modules" | "policy";

export default function SaaSOrganizationsPortalPage() {
  const { t } = useTranslation();

  const [orgs, setOrgs] = useState<any[]>([]);
  const [selectedOrgId, setSelectedOrgId] = useState<string | null>(null);
  const [members, setMembers] = useState<any[]>([]);
  const [projects, setProjects] = useState<any[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string | null>(null);

  const [projectTab, setProjectTab] = useState<ProjectTab>("analytics");
  const [analytics, setAnalytics] = useState<any>(null);
  const [credentials, setCredentials] = useState<any[]>([]);
  const [origins, setOrigins] = useState<any[]>([]);
  const [modules, setModules] = useState<any[]>([]);
  const [policy, setPolicy] = useState<any>(null);

  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  // Forms
  const [showNewOrg, setShowNewOrg] = useState(false);
  const [newOrgName, setNewOrgName] = useState("");
  const [newOrgSlug, setNewOrgSlug] = useState("");
  const [newOrgTier, setNewOrgTier] = useState("PRO");

  const [showNewProject, setShowNewProject] = useState(false);
  const [newProjName, setNewProjName] = useState("");
  const [newProjIdentifier, setNewProjIdentifier] = useState("");
  const [newProjEnv, setNewProjEnv] = useState("DEVELOPMENT");

  const [inviteEmail, setInviteEmail] = useState("");
  const [inviteRole, setInviteRole] = useState("DEVELOPER");

  const [newKeyName, setNewKeyName] = useState("");
  const [createdSecretKey, setCreatedSecretKey] = useState<string | null>(null);
  const [copiedSecret, setCopiedSecret] = useState(false);

  const [newOriginUrl, setNewOriginUrl] = useState("");
  const [newOriginWildcard, setNewOriginWildcard] = useState(false);

  useEffect(() => {
    loadOrganizations();
  }, []);

  useEffect(() => {
    if (selectedOrgId) {
      loadOrganizationDetails(selectedOrgId);
    } else {
      setMembers([]);
      setProjects([]);
      setSelectedProjectId(null);
    }
  }, [selectedOrgId]);

  useEffect(() => {
    if (selectedProjectId) {
      loadProjectDetails(selectedProjectId);
    } else {
      setAnalytics(null);
      setCredentials([]);
      setOrigins([]);
      setModules([]);
      setPolicy(null);
    }
  }, [selectedProjectId]);

  const loadOrganizations = async (preferredOrgId?: string) => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const list = await api.organizations.listMine();
      setOrgs(list);
      if (preferredOrgId && list.some((o) => o.id === preferredOrgId)) {
        setSelectedOrgId(preferredOrgId);
      } else if (list.length > 0 && (!selectedOrgId || !list.some((o) => o.id === selectedOrgId))) {
        setSelectedOrgId(list[0].id);
      } else if (list.length === 0) {
        setSelectedOrgId(null);
        setShowNewOrg(true);
      }
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to load organizations");
    } finally {
      setLoading(false);
    }
  };

  const loadOrganizationDetails = async (orgId: string, preferredProjId?: string) => {
    try {
      const [mList, pList] = await Promise.all([
        api.organizations.listMembers(orgId).catch(() => []),
        api.projects.listByOrg(orgId).catch(() => []),
      ]);
      setMembers(mList);
      setProjects(pList);
      if (preferredProjId && pList.some((p) => p.id === preferredProjId)) {
        setSelectedProjectId(preferredProjId);
      } else if (pList.length > 0) {
        setSelectedProjectId(pList[0].id);
      } else {
        setSelectedProjectId(null);
      }
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  };

  const loadProjectDetails = async (projectId: string) => {
    try {
      const [a, c, o, m, p] = await Promise.all([
        api.projects.getAnalytics(projectId).catch(() => null),
        api.projects.listCredentials(projectId).catch(() => []),
        api.projects.listOrigins(projectId).catch(() => []),
        api.projects.getModules(projectId).catch(() => []),
        api.projects.getPolicy(projectId).catch(() => null),
      ]);
      setAnalytics(a);
      setCredentials(c);
      setOrigins(o);
      setModules(m);
      setPolicy(p);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  };

  const handleCreateOrg = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    setBanner(null);
    try {
      const created = await api.organizations.create({
        name: newOrgName.trim(),
        slug: newOrgSlug.trim().toLowerCase(),
        billingTier: newOrgTier,
      });
      setNewOrgName("");
      setNewOrgSlug("");
      setShowNewOrg(false);
      setBanner(`Organization "${created.name}" created.`);
      await loadOrganizations(created.id);
    } catch (err: any) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleInviteMember = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedOrgId) return;
    setBusy(true);
    setErrorMsg(null);
    setBanner(null);
    try {
      const added = await api.organizations.inviteMember(selectedOrgId, {
        email: inviteEmail.trim(),
        role: inviteRole,
      });
      setInviteEmail("");
      setBanner(`Member ${added.email} added as ${added.role}.`);
      await loadOrganizationDetails(selectedOrgId, selectedProjectId || undefined);
    } catch (err: any) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRoleChange = async (userId: string, role: string) => {
    if (!selectedOrgId) return;
    setErrorMsg(null);
    try {
      await api.organizations.updateMemberRole(selectedOrgId, userId, role);
      setBanner(`Updated role to ${role}.`);
      await loadOrganizationDetails(selectedOrgId, selectedProjectId || undefined);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  };

  const handleRemoveMember = async (userId: string) => {
    if (!selectedOrgId || !confirm("Remove this member from the organization?")) return;
    setErrorMsg(null);
    try {
      await api.organizations.removeMember(selectedOrgId, userId);
      setBanner("Member removed.");
      await loadOrganizationDetails(selectedOrgId, selectedProjectId || undefined);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  };

  const handleCreateProject = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedOrgId) return;
    setBusy(true);
    setErrorMsg(null);
    setBanner(null);
    try {
      const created = await api.projects.create({
        organizationId: selectedOrgId,
        name: newProjName.trim(),
        identifier: newProjIdentifier.trim().toLowerCase(),
        environment: newProjEnv,
      });
      setNewProjName("");
      setNewProjIdentifier("");
      setShowNewProject(false);
      setBanner(`Project "${created.name}" provisioned with default modules and policy.`);
      await loadOrganizations(selectedOrgId);
      await loadOrganizationDetails(selectedOrgId, created.id);
    } catch (err: any) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleCreateApiKey = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProjectId) return;
    setBusy(true);
    setErrorMsg(null);
    setCopiedSecret(false);
    try {
      const created = await api.projects.createCredential(selectedProjectId, newKeyName.trim() || "Production Key");
      setNewKeyName("");
      setCreatedSecretKey(created.rawSecretKey);
      setBanner(`API key "${created.name}" created.`);
      await loadProjectDetails(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRotateKey = async (credId: string) => {
    if (!selectedProjectId) return;
    setErrorMsg(null);
    setCopiedSecret(false);
    try {
      const rotated = await api.projects.rotateCredential(selectedProjectId, credId);
      setCreatedSecretKey(rotated.rawSecretKey);
      setBanner("API key rotated cleanly; previous key revoked.");
      await loadProjectDetails(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  };

  const handleRevokeKey = async (credId: string) => {
    if (!selectedProjectId || !confirm("Revoke this API key immediately?")) return;
    setErrorMsg(null);
    try {
      await api.projects.revokeCredential(selectedProjectId, credId);
      setBanner("API key revoked.");
      await loadProjectDetails(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  };

  const handleAddOrigin = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProjectId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await api.projects.addOrigin(selectedProjectId, {
        originUrl: newOriginUrl.trim(),
        isWildcardAllowed: newOriginWildcard,
      });
      setNewOriginUrl("");
      setNewOriginWildcard(false);
      setBanner("Origin added to allowlist.");
      await loadProjectDetails(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteOrigin = async (originId: string) => {
    if (!selectedProjectId) return;
    setErrorMsg(null);
    try {
      await api.projects.deleteOrigin(selectedProjectId, originId);
      setBanner("Origin removed.");
      await loadProjectDetails(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  };

  const handleToggleModule = async (mod: any) => {
    if (!selectedProjectId) return;
    setErrorMsg(null);
    setBanner(null);
    try {
      await api.projects.toggleModule(selectedProjectId, {
        moduleName: mod.moduleName,
        active: !mod.active,
      });
      setBanner(`Module ${mod.moduleName} updated to ${!mod.active ? "ACTIVE" : "INACTIVE"}.`);
      await loadProjectDetails(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  };

  const handleSavePolicy = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProjectId || !policy) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const updated = await api.projects.updatePolicy(selectedProjectId, {
        policyMode: policy.policyMode,
        requireLiveness: policy.requireLiveness,
        allowPasswordFallback: policy.allowPasswordFallback,
        lockoutThreshold: Number(policy.lockoutThreshold) || 5,
        sessionDurationMinutes: Number(policy.sessionDurationMinutes) || 1440,
      });
      setPolicy(updated);
      setBanner(`Authentication policy saved (${updated.policyMode}).`);
      await loadProjectDetails(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err.message);
    } finally {
      setBusy(false);
    }
  };

  const handleRevokeSession = async (sessionId: string) => {
    if (!selectedProjectId) return;
    setErrorMsg(null);
    try {
      await api.projects.revokeSession(selectedProjectId, sessionId);
      setBanner("Project session administratively revoked.");
      await loadProjectDetails(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err.message);
    }
  };

  const selectedOrg = orgs.find((o) => o.id === selectedOrgId) || null;
  const selectedProj = projects.find((p) => p.id === selectedProjectId) || null;

  return (
    <div className="space-y-6 max-w-5xl">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2.5">
            <Building2 className="w-6 h-6 text-fg-subtle" />
            <span>{t("saas.title")}</span>
          </h1>
          <p className="text-xs text-slate-400 mt-1">{t("saas.subtitle")}</p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={() => loadOrganizations(selectedOrgId || undefined)}
            className="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold flex items-center gap-1.5"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>Refresh</span>
          </button>
          <button
            onClick={() => setShowNewOrg((v) => !v)}
            className="px-3.5 py-2 rounded-xl bg-neutral-50 hover:bg-neutral-200 text-neutral-950 text-xs font-semibold flex items-center gap-1.5"
          >
            <Plus className="w-3.5 h-3.5" />
            <span>{t("saas.createOrg")}</span>
          </button>
        </div>
      </div>

      {banner && (
        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{banner}</span>
        </div>
      )}
      {errorMsg && (
        <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Create Organization Drawer */}
      {showNewOrg && (
        <form onSubmit={handleCreateOrg} className="surface p-5 rounded-2xl border border-line-strong space-y-4">
          <h3 className="text-sm font-bold text-white">{t("saas.createOrg")}</h3>
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <input
              type="text"
              required
              value={newOrgName}
              onChange={(e) => setNewOrgName(e.target.value)}
              placeholder={t("saas.orgName")}
              className="px-3 py-2 rounded-xl bg-navy-900 border border-slate-700 text-xs text-white outline-none"
            />
            <input
              type="text"
              required
              value={newOrgSlug}
              onChange={(e) => setNewOrgSlug(e.target.value)}
              placeholder="acme-corp"
              className="px-3 py-2 rounded-xl bg-navy-900 border border-slate-700 text-xs font-mono text-white outline-none"
            />
            <select
              value={newOrgTier}
              onChange={(e) => setNewOrgTier(e.target.value)}
              className="px-3 py-2 rounded-xl bg-navy-900 border border-slate-700 text-xs text-white outline-none"
            >
              <option value="FREE">FREE</option>
              <option value="PRO">PRO</option>
              <option value="ENTERPRISE">ENTERPRISE</option>
            </select>
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowNewOrg(false)}
              className="px-3 py-1.5 rounded-lg text-xs text-slate-400 hover:text-white"
            >
              Cancel
            </button>
            <button
              type="submit"
              disabled={busy}
              className="px-4 py-1.5 rounded-lg bg-neutral-50 hover:bg-neutral-200 text-neutral-950 text-xs font-semibold"
            >
              {t("saas.createOrg")}
            </button>
          </div>
        </form>
      )}

      {/* Organization Selector Cards */}
      {orgs.length === 0 ? (
        <div className="surface p-6 rounded-2xl border border-slate-700/80 text-xs text-slate-400">
          {t("saas.noOrgs")}
        </div>
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-4">
          {orgs.map((o) => {
            const active = o.id === selectedOrgId;
            return (
              <button
                key={o.id}
                onClick={() => setSelectedOrgId(o.id)}
                className={`text-left p-4 rounded-2xl border transition-all ${
                  active
                    ? "bg-neutral-800/60 border-blue-500 shadow-md"
                    : "surface border-slate-700/80 hover:border-slate-600"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <h4 className="font-bold text-sm text-white truncate">{o.name}</h4>
                  <span className="px-2 py-0.5 rounded bg-slate-800 text-[10px] font-mono text-fg-muted">
                    {o.myRole}
                  </span>
                </div>
                <p className="text-[11px] font-mono text-slate-400 mt-1">{o.slug} • {o.billingTier}</p>
                <div className="flex items-center gap-4 mt-3 text-[11px] text-slate-300">
                  <span>{o.projectCount} {t("saas.projects")}</span>
                  <span>{o.memberCount} Members</span>
                </div>
              </button>
            );
          })}
        </div>
      )}

      {/* Active Organization Section: Team RBAC + Projects */}
      {selectedOrg && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
          {/* Left: Team Members & RBAC */}
          <div className="lg:col-span-5 surface p-5 rounded-2xl border border-slate-700/80 space-y-4">
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <Users className="w-4 h-4 text-fg-subtle" />
              <span>{t("saas.teamMembers")} ({members.length})</span>
            </h3>

            <form onSubmit={handleInviteMember} className="space-y-2">
              <div className="flex gap-2">
                <input
                  type="email"
                  required
                  value={inviteEmail}
                  onChange={(e) => setInviteEmail(e.target.value)}
                  placeholder={t("saas.inviteEmail")}
                  className="flex-1 px-3 py-1.5 rounded-xl bg-navy-900 border border-slate-700 text-xs text-white outline-none"
                />
                <select
                  value={inviteRole}
                  onChange={(e) => setInviteRole(e.target.value)}
                  className="px-2.5 py-1.5 rounded-xl bg-navy-900 border border-slate-700 text-xs text-white outline-none"
                >
                  <option value="ADMIN">ADMIN</option>
                  <option value="DEVELOPER">DEVELOPER</option>
                  <option value="SECURITY_MANAGER">SECURITY_MANAGER</option>
                  <option value="AUDITOR">AUDITOR</option>
                </select>
              </div>
              <button
                type="submit"
                disabled={busy}
                className="w-full py-1.5 rounded-xl bg-neutral-50 hover:bg-neutral-200 text-neutral-950 text-xs font-semibold"
              >
                {t("saas.inviteBtn")}
              </button>
            </form>

            <div className="divide-y divide-slate-800 text-xs">
              {members.map((m) => (
                <div key={m.id} className="py-2.5 flex items-center justify-between gap-2">
                  <div className="min-w-0">
                    <p className="font-semibold text-white truncate">{m.email}</p>
                    <p className="text-[10px] font-mono text-slate-400">
                      {m.joinedAt ? `Joined ${new Date(m.joinedAt).toLocaleDateString()}` : "Invited"}
                    </p>
                  </div>
                  <div className="flex items-center gap-1.5 shrink-0">
                    {m.role === "OWNER" ? (
                      <span className="px-2 py-0.5 rounded bg-amber-500/20 text-amber-300 font-mono text-[10px]">
                        OWNER
                      </span>
                    ) : (
                      <>
                        <select
                          value={m.role}
                          onChange={(e) => handleRoleChange(m.userId, e.target.value)}
                          className="px-1.5 py-1 rounded bg-navy-900 border border-slate-700 text-[10px] font-mono text-slate-200"
                        >
                          <option value="ADMIN">ADMIN</option>
                          <option value="DEVELOPER">DEVELOPER</option>
                          <option value="SECURITY_MANAGER">SECURITY_MANAGER</option>
                          <option value="AUDITOR">AUDITOR</option>
                        </select>
                        <button
                          onClick={() => handleRemoveMember(m.userId)}
                          className="p-1 text-slate-400 hover:text-rose-400"
                          title="Remove member"
                        >
                          <Trash2 className="w-3.5 h-3.5" />
                        </button>
                      </>
                    )}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Right: Projects List & Creator */}
          <div className="lg:col-span-7 surface p-5 rounded-2xl border border-slate-700/80 space-y-4">
            <div className="flex items-center justify-between">
              <h3 className="text-sm font-bold text-white flex items-center gap-2">
                <FolderKanban className="w-4 h-4 text-emerald-400" />
                <span>{t("saas.projects")} ({projects.length})</span>
              </h3>
              <button
                onClick={() => setShowNewProject((v) => !v)}
                className="px-3 py-1.5 rounded-lg bg-neutral-50 hover:bg-neutral-200 text-neutral-950 text-xs font-semibold flex items-center gap-1"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{t("saas.createProject")}</span>
              </button>
            </div>

            {showNewProject && (
              <form onSubmit={handleCreateProject} className="p-3.5 rounded-xl bg-navy-900 border border-slate-700 space-y-3">
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                  <input
                    type="text"
                    required
                    value={newProjName}
                    onChange={(e) => setNewProjName(e.target.value)}
                    placeholder={t("saas.projName")}
                    className="px-3 py-1.5 rounded-lg bg-navy-950 border border-slate-700 text-xs text-white outline-none"
                  />
                  <input
                    type="text"
                    required
                    value={newProjIdentifier}
                    onChange={(e) => setNewProjIdentifier(e.target.value)}
                    placeholder="web-app-prod"
                    className="px-3 py-1.5 rounded-lg bg-navy-950 border border-slate-700 text-xs font-mono text-white outline-none"
                  />
                  <select
                    value={newProjEnv}
                    onChange={(e) => setNewProjEnv(e.target.value)}
                    className="px-3 py-1.5 rounded-lg bg-navy-950 border border-slate-700 text-xs text-white outline-none"
                  >
                    <option value="DEVELOPMENT">DEVELOPMENT</option>
                    <option value="STAGING">STAGING</option>
                    <option value="PRODUCTION">PRODUCTION</option>
                  </select>
                </div>
                <div className="flex justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setShowNewProject(false)}
                    className="px-2.5 py-1 text-xs text-slate-400"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={busy}
                    className="px-3 py-1 rounded-lg bg-neutral-50 hover:bg-neutral-200 text-neutral-950 text-xs font-semibold"
                  >
                    {t("saas.createProject")}
                  </button>
                </div>
              </form>
            )}

            {projects.length === 0 ? (
              <p className="text-xs text-slate-400 py-4">No projects yet. Create a project to generate API keys and configure policies.</p>
            ) : (
              <div className="space-y-2">
                {projects.map((p) => {
                  const selected = p.id === selectedProjectId;
                  return (
                    <button
                      key={p.id}
                      onClick={() => setSelectedProjectId(p.id)}
                      className={`w-full text-left p-3 rounded-xl border flex items-center justify-between transition-all ${
                        selected
                          ? "bg-emerald-500/15 border-emerald-500/60"
                          : "bg-navy-900/70 border-slate-800 hover:border-slate-700"
                      }`}
                    >
                      <div>
                        <h5 className="text-xs font-bold text-white">{p.name}</h5>
                        <p className="text-[11px] font-mono text-slate-400">{p.identifier} • {p.id}</p>
                      </div>
                      <span
                        className={`px-2 py-0.5 rounded text-[10px] font-mono font-semibold ${
                          p.environment === "PRODUCTION"
                            ? "bg-rose-500/20 text-rose-300"
                            : "bg-neutral-800/60 text-fg-muted"
                        }`}
                      >
                        {p.environment}
                      </span>
                    </button>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Selected Project Portal Workspace */}
      {selectedProj && (
        <div className="surface p-6 rounded-2xl border border-slate-700/80 space-y-5">
          <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-4">
            <div>
              <h3 className="text-lg font-bold text-white">{selectedProj.name}</h3>
              <p className="text-xs font-mono text-slate-400">
                Project ID: {selectedProj.id} • Env: {selectedProj.environment}
              </p>
            </div>

            <div className="flex flex-wrap bg-navy-900 border border-slate-700/80 rounded-xl p-1 text-xs gap-1">
              <button
                onClick={() => setProjectTab("analytics")}
                className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 ${
                  projectTab === "analytics" ? "bg-neutral-50 text-neutral-950" : "text-slate-400 hover:text-white"
                }`}
              >
                <BarChart3 className="w-3.5 h-3.5" />
                <span>Analytics &amp; Logs</span>
              </button>
              <button
                onClick={() => setProjectTab("credentials")}
                className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 ${
                  projectTab === "credentials" ? "bg-neutral-50 text-neutral-950" : "text-slate-400 hover:text-white"
                }`}
              >
                <Key className="w-3.5 h-3.5" />
                <span>API Keys &amp; Origins</span>
              </button>
              <button
                onClick={() => setProjectTab("modules")}
                className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 ${
                  projectTab === "modules" ? "bg-neutral-50 text-neutral-950" : "text-slate-400 hover:text-white"
                }`}
              >
                <Cpu className="w-3.5 h-3.5" />
                <span>Modules</span>
              </button>
              <button
                onClick={() => setProjectTab("policy")}
                className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1.5 ${
                  projectTab === "policy" ? "bg-neutral-50 text-neutral-950" : "text-slate-400 hover:text-white"
                }`}
              >
                <Shield className="w-3.5 h-3.5" />
                <span>Policy</span>
              </button>
            </div>
          </div>

          {/* TAB 1: ANALYTICS, SESSIONS & SECURITY LOGS */}
          {projectTab === "analytics" && analytics && (
            <div className="space-y-5">
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
                <div className="p-3 rounded-xl bg-navy-900 border border-slate-800">
                  <span className="text-[10px] text-slate-400 uppercase block">{t("saas.totalUsers")}</span>
                  <span className="text-lg font-bold text-white">{analytics.totalUsers}</span>
                </div>
                <div className="p-3 rounded-xl bg-navy-900 border border-slate-800">
                  <span className="text-[10px] text-slate-400 uppercase block">{t("saas.activeSessions")}</span>
                  <span className="text-lg font-bold text-fg-muted">{analytics.activeSessionsCount}</span>
                </div>
                <div className="p-3 rounded-xl bg-navy-900 border border-slate-800">
                  <span className="text-[10px] text-slate-400 uppercase block">{t("saas.passkeysCount")}</span>
                  <span className="text-lg font-bold text-emerald-400">{analytics.enrolledPasskeys}</span>
                </div>
                <div className="p-3 rounded-xl bg-navy-900 border border-slate-800">
                  <span className="text-[10px] text-slate-400 uppercase block">{t("saas.facesCount")}</span>
                  <span className="text-lg font-bold text-neutral-300">{analytics.enrolledFaces}</span>
                </div>
                <div className="p-3 rounded-xl bg-navy-900 border border-slate-800">
                  <span className="text-[10px] text-slate-400 uppercase block">{t("saas.logins24h")}</span>
                  <span className="text-lg font-bold text-white">
                    {analytics.logins24h}{" "}
                    <span className="text-[10px] text-slate-400 font-mono">
                      ({analytics.successfulLogins24h}✓/{analytics.failedLogins24h}✕)
                    </span>
                  </span>
                </div>
                <div className="p-3 rounded-xl bg-navy-900 border border-slate-800">
                  <span className="text-[10px] text-slate-400 uppercase block">{t("saas.highRiskEvents7d")}</span>
                  <span className={`text-lg font-bold ${analytics.highRiskEvents7d > 0 ? "text-amber-400" : "text-slate-200"}`}>
                    {analytics.highRiskEvents7d}
                  </span>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-2 gap-5 text-xs">
                {/* Project Active Sessions */}
                <div className="p-4 rounded-xl bg-navy-900 border border-slate-800 space-y-3">
                  <h4 className="font-bold text-white">{t("saas.projectSessions")}</h4>
                  {analytics.activeSessions.length === 0 ? (
                    <p className="text-slate-500">No active sessions in this project.</p>
                  ) : (
                    <div className="divide-y divide-slate-800">
                      {analytics.activeSessions.map((s: any) => (
                        <div key={s.id} className="py-2 flex items-center justify-between gap-2">
                          <div>
                            <p className="font-semibold text-white">{s.userEmail}</p>
                            <p className="text-[10px] font-mono text-slate-400">
                              {s.deviceName} • IP: {s.ipAddress || "127.0.0.1"} • RISK {s.riskScore} ({s.riskLevel})
                            </p>
                          </div>
                          <button
                            onClick={() => handleRevokeSession(s.id)}
                            className="px-2 py-1 rounded bg-slate-800 hover:bg-rose-500/20 text-rose-300 text-[10px] font-semibold"
                          >
                            Revoke
                          </button>
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Recent Security Events */}
                <div className="p-4 rounded-xl bg-navy-900 border border-slate-800 space-y-3">
                  <h4 className="font-bold text-white">{t("saas.auditLogs")}</h4>
                  {analytics.recentSecurityEvents.length === 0 ? (
                    <p className="text-slate-500">No security events recorded for this project yet.</p>
                  ) : (
                    <div className="divide-y divide-slate-800 max-h-60 overflow-y-auto">
                      {analytics.recentSecurityEvents.map((ev: any) => (
                        <div key={ev.id} className="py-2 space-y-0.5">
                          <div className="flex items-center gap-2">
                            <span className="font-semibold text-white">{ev.eventType}</span>
                            <span className="px-1.5 py-0.5 rounded bg-slate-800 font-mono text-[10px] text-amber-300">
                              {ev.severity}
                            </span>
                          </div>
                          <p className="text-[11px] text-slate-400">{ev.description}</p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* TAB 2: API KEYS & ORIGINS */}
          {projectTab === "credentials" && (
            <div className="space-y-6">
              {createdSecretKey && (
                <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/40 space-y-2 text-xs">
                  <div className="flex items-center justify-between text-amber-300 font-semibold">
                    <span>{t("saas.copyKeyOnce")}</span>
                    <button
                      onClick={() => {
                        navigator.clipboard.writeText(createdSecretKey).catch(() => {});
                        setCopiedSecret(true);
                      }}
                      className="px-2.5 py-1 rounded bg-amber-500/20 hover:bg-amber-500/30 flex items-center gap-1"
                    >
                      <Copy className="w-3 h-3" />
                      <span>{copiedSecret ? "Copied" : "Copy Key"}</span>
                    </button>
                  </div>
                  <div className="p-2.5 rounded-lg bg-navy-950 font-mono text-white break-all select-all">
                    {createdSecretKey}
                  </div>
                </div>
              )}

              {/* API Credentials */}
              <div className="space-y-3">
                <h4 className="text-sm font-bold text-white flex items-center gap-2">
                  <Key className="w-4 h-4 text-fg-subtle" />
                  <span>{t("saas.apiKeys")}</span>
                </h4>
                <form onSubmit={handleCreateApiKey} className="flex gap-2">
                  <input
                    type="text"
                    value={newKeyName}
                    onChange={(e) => setNewKeyName(e.target.value)}
                    placeholder={t("saas.keyName")}
                    className="flex-1 px-3 py-2 rounded-xl bg-navy-900 border border-slate-700 text-xs text-white outline-none"
                  />
                  <button
                    type="submit"
                    disabled={busy}
                    className="px-4 py-2 rounded-xl bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold"
                  >
                    {t("saas.generateKey")}
                  </button>
                </form>

                <div className="divide-y divide-slate-800 text-xs">
                  {credentials.map((c) => (
                    <div key={c.id} className="py-2.5 flex flex-wrap items-center justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className="font-semibold text-white">{c.name}</span>
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                              c.active ? "bg-emerald-500/15 text-emerald-300" : "bg-rose-500/15 text-rose-300"
                            }`}
                          >
                            {c.active ? "ACTIVE" : "REVOKED"}
                          </span>
                        </div>
                        <p className="text-[11px] font-mono text-slate-400">
                          {c.keyPrefix}... • Client ID: {c.clientId}
                        </p>
                      </div>
                      {c.active && (
                        <div className="flex items-center gap-2">
                          <button
                            onClick={() => handleRotateKey(c.id)}
                            className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-neutral-700 text-fg-muted text-[11px] font-semibold flex items-center gap-1"
                          >
                            <RotateCw className="w-3 h-3" />
                            <span>{t("saas.rotate")}</span>
                          </button>
                          <button
                            onClick={() => handleRevokeKey(c.id)}
                            className="px-2.5 py-1 rounded-lg bg-slate-800 hover:bg-rose-500/20 text-rose-300 text-[11px] font-semibold flex items-center gap-1"
                          >
                            <Ban className="w-3 h-3" />
                            <span>{t("saas.revoke")}</span>
                          </button>
                        </div>
                      )}
                    </div>
                  ))}
                </div>
              </div>

              {/* Allowed Origins */}
              <div className="space-y-3 pt-4 border-t border-slate-800">
                <h4 className="text-sm font-bold text-white flex items-center gap-2">
                  <Globe className="w-4 h-4 text-fg-subtle" />
                  <span>{t("saas.origins")}</span>
                </h4>
                <p className="text-[11px] text-slate-400">
                  {t("saas.originPolicyHint")}
                </p>
                <form onSubmit={handleAddOrigin} className="flex flex-wrap items-center gap-2">
                  <input
                    type="text"
                    required
                    value={newOriginUrl}
                    onChange={(e) => setNewOriginUrl(e.target.value)}
                    placeholder={t("saas.originUrl")}
                    className="flex-1 min-w-[200px] px-3 py-2 rounded-xl bg-navy-900 border border-slate-700 text-xs font-mono text-white outline-none"
                  />
                  <label className="flex items-center gap-1.5 text-xs text-slate-300 px-2">
                    <input
                      type="checkbox"
                      checked={newOriginWildcard}
                      onChange={(e) => setNewOriginWildcard(e.target.checked)}
                      className="rounded border-slate-600 bg-navy-900"
                    />
                    <span>{t("saas.wildcard")}</span>
                  </label>
                  <button
                    type="submit"
                    disabled={busy}
                    className="px-4 py-2 rounded-xl bg-neutral-50 hover:bg-neutral-200 text-neutral-950 text-xs font-semibold"
                  >
                    {t("saas.addOrigin")}
                  </button>
                </form>

                <div className="divide-y divide-slate-800 text-xs">
                  {origins.map((o) => (
                    <div key={o.id} className="py-2 flex items-center justify-between">
                      <div>
                        <span className="font-mono text-white">{o.originUrl}</span>
                        {o.isWildcardAllowed && (
                          <span className="ml-2 px-1.5 py-0.5 rounded bg-neutral-800/60 text-neutral-300 text-[10px]">
                            WILDCARD
                          </span>
                        )}
                      </div>
                      <button
                        onClick={() => handleDeleteOrigin(o.id)}
                        className="p-1 text-slate-400 hover:text-rose-400"
                        title="Remove origin"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                      </button>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}

          {/* TAB 3: MODULE ACTIVATION WITH REAL-TIME DEPENDENCY STATUS */}
          {projectTab === "modules" && (
            <div className="space-y-3">
              <h4 className="text-sm font-bold text-white flex items-center gap-2">
                <Cpu className="w-4 h-4 text-neutral-300" />
                <span>{t("saas.modulesTitle")}</span>
              </h4>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                {modules.map((m) => (
                  <div
                    key={m.moduleName}
                    className="p-4 rounded-xl bg-navy-900 border border-slate-800 flex items-start justify-between gap-3"
                  >
                    <div className="space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono font-bold text-white">{m.moduleName}</span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                            m.active ? "bg-emerald-500/20 text-emerald-300" : "bg-slate-800 text-slate-400"
                          }`}
                        >
                          {m.active ? t("saas.active") : t("saas.inactive")}
                        </span>
                        {m.productionBlocked && (
                          <span className="px-1.5 py-0.5 rounded bg-rose-500/20 text-rose-300 text-[10px] font-mono">
                            PROD GUARD
                          </span>
                        )}
                      </div>
                      <p className="text-[11px] text-slate-400">{m.dependencyNote}</p>
                      {m.dependsOn && m.dependsOn.length > 0 && (
                        <p className="text-[10px] font-mono text-amber-300">
                          {t("saas.dependsOn")}: {m.dependsOn.join(", ")}
                        </p>
                      )}
                      {m.requiredBy && m.requiredBy.length > 0 && (
                        <p className="text-[10px] font-mono text-fg-muted">
                          {t("saas.requiredBy")}: {m.requiredBy.join(", ")}
                        </p>
                      )}
                    </div>

                    <button
                      onClick={() => handleToggleModule(m)}
                      className={`px-3 py-1.5 rounded-lg font-semibold flex items-center gap-1 shrink-0 transition-colors ${
                        m.active
                          ? "bg-emerald-600/20 hover:bg-rose-500/20 border border-emerald-500/40 hover:border-rose-500/40 text-emerald-300 hover:text-rose-300"
                          : "bg-slate-800 hover:bg-slate-700 text-slate-300 hover:text-white border border-slate-700"
                      }`}
                    >
                      <Power className="w-3.5 h-3.5" />
                      <span>{m.active ? "Disable" : "Enable"}</span>
                    </button>
                  </div>
                ))}
              </div>
            </div>
          )}

          {/* TAB 4: POLICY SELECTOR */}
          {projectTab === "policy" && policy && (
            <form onSubmit={handleSavePolicy} className="space-y-4 text-xs max-w-2xl">
              <h4 className="text-sm font-bold text-white flex items-center gap-2">
                <Shield className="w-4 h-4 text-fg-subtle" />
                <span>{t("saas.policyTitle")}</span>
              </h4>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
                {["STANDARD", "ADVANCED", "HIGH_SECURITY"].map((mode) => (
                  <button
                    type="button"
                    key={mode}
                    onClick={() => setPolicy({ ...policy, policyMode: mode })}
                    className={`p-3 rounded-xl border text-left transition-all ${
                      policy.policyMode === mode
                        ? "bg-neutral-800/60 border-blue-500 text-white"
                        : "bg-navy-900 border-slate-800 text-slate-400 hover:text-white"
                    }`}
                  >
                    <span className="font-mono font-bold block">{mode}</span>
                    <span className="text-[10px] block mt-1">
                      {mode === "STANDARD"
                        ? "Flexible fallback & alerts"
                        : mode === "ADVANCED"
                        ? "Escalates anomalous sign-ins to MFA"
                        : "Strict Passkey MFA & passwordless recovery"}
                    </span>
                  </button>
                ))}
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div>
                  <label className="block text-slate-300 font-semibold mb-1">{t("saas.lockoutThreshold")}</label>
                  <input
                    type="number"
                    min={1}
                    max={20}
                    value={policy.lockoutThreshold}
                    onChange={(e) => setPolicy({ ...policy, lockoutThreshold: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-xl bg-navy-900 border border-slate-700 text-white"
                  />
                </div>
                <div>
                  <label className="block text-slate-300 font-semibold mb-1">{t("saas.sessionDuration")}</label>
                  <input
                    type="number"
                    min={5}
                    max={43200}
                    value={policy.sessionDurationMinutes}
                    onChange={(e) => setPolicy({ ...policy, sessionDurationMinutes: Number(e.target.value) })}
                    className="w-full px-3 py-2 rounded-xl bg-navy-900 border border-slate-700 text-white"
                  />
                </div>
              </div>

              <div className="space-y-2">
                <label className="flex items-center gap-2 text-slate-300">
                  <input
                    type="checkbox"
                    checked={policy.requireLiveness}
                    onChange={(e) => setPolicy({ ...policy, requireLiveness: e.target.checked })}
                  />
                  <span>{t("saas.requireLiveness")}</span>
                </label>
                <label className="flex items-center gap-2 text-slate-300">
                  <input
                    type="checkbox"
                    checked={policy.allowPasswordFallback}
                    onChange={(e) => setPolicy({ ...policy, allowPasswordFallback: e.target.checked })}
                  />
                  <span>{t("saas.allowPasswordFallback")}</span>
                </label>
              </div>

              <div className="p-3 rounded-xl bg-amber-500/10 border border-amber-500/20 text-[11px] text-amber-300 flex items-start gap-2">
                <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
                <span>
                  Note: Standalone face-only authentication remains strictly locked under Stage 4.5 evaluation gates regardless of standard policy edits.
                </span>
              </div>

              <button
                type="submit"
                disabled={busy}
                className="px-5 py-2.5 rounded-xl bg-neutral-50 hover:bg-neutral-200 text-neutral-950 font-semibold"
              >
                {t("saas.savePolicy")}
              </button>
            </form>
          )}
        </div>
      )}
    </div>
  );
}
