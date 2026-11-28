"use client";

import React, { useEffect, useMemo, useState } from "react";
import Link from "next/link";
import {
  Code2,
  Webhook,
  BookOpen,
  Copy,
  CheckCircle2,
  AlertCircle,
  Send,
  RotateCw,
  Trash2,
  ExternalLink,
  ShieldCheck,
  Terminal,
  Search,
  Plus,
} from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { api } from "@/lib/api";

type DevTab = "sdk" | "webhooks" | "openapi";

const ALL_WEBHOOK_EVENTS = [
  "auth.login.succeeded",
  "auth.login.failed",
  "passkey.registered",
  "passkey.revoked",
  "face.enrolled",
  "face.verified",
  "security.risk.escalated",
  "recovery.completed",
  "developer.webhook.test",
];

export default function DeveloperPortalPage() {
  const { t } = useTranslation();
  const [tab, setTab] = useState<DevTab>("sdk");

  const [orgs, setOrgs] = useState<any[]>([]);
  const [selectedOrgId, setSelectedOrgId] = useState<string>("");
  const [projects, setProjects] = useState<any[]>([]);
  const [selectedProjectId, setSelectedProjectId] = useState<string>("");

  const [snippets, setSnippets] = useState<any>(null);
  const [webhooks, setWebhooks] = useState<any[]>([]);
  const [deliveries, setDeliveries] = useState<any[]>([]);
  const [openApiSpec, setOpenApiSpec] = useState<any>(null);
  const [openApiSearch, setOpenApiSearch] = useState("");
  const [selectedTag, setSelectedTag] = useState<string>("ALL");

  const [loading, setLoading] = useState(true);
  const [busy, setBusy] = useState(false);
  const [banner, setBanner] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Webhook creation form
  const [newUrl, setNewUrl] = useState("");
  const [newDesc, setNewDesc] = useState("");
  const [newEvents, setNewEvents] = useState<string[]>([
    "auth.login.succeeded",
    "passkey.registered",
    "face.verified",
    "developer.webhook.test",
  ]);
  const [revealedSecret, setRevealedSecret] = useState<string | null>(null);

  // Interactive signature verifier
  const [verifyPayload, setVerifyPayload] = useState('{"id":"evt_sample","type":"developer.webhook.test"}');
  const [verifyHeader, setVerifyHeader] = useState("");
  const [verifySecret, setVerifySecret] = useState("");
  const [verifyResult, setVerifyResult] = useState<any>(null);

  useEffect(() => {
    loadInitial();
  }, []);

  useEffect(() => {
    if (selectedOrgId) {
      loadProjects(selectedOrgId);
    } else {
      setProjects([]);
      setSelectedProjectId("");
    }
  }, [selectedOrgId]);

  useEffect(() => {
    if (selectedProjectId) {
      loadDeveloperProjectData(selectedProjectId);
    }
  }, [selectedProjectId]);

  const loadInitial = async () => {
    setLoading(true);
    try {
      const [orgList, spec] = await Promise.all([
        api.organizations.listMine(),
        api.developer.getOpenApiSpec().catch(() => null),
      ]);
      setOrgs(orgList || []);
      if (orgList && orgList.length > 0) {
        setSelectedOrgId(orgList[0].id);
      }
      if (spec) {
        setOpenApiSpec(spec);
      }
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to load developer portal");
    } finally {
      setLoading(false);
    }
  };

  const loadProjects = async (orgId: string) => {
    try {
      const projList = await api.projects.listByOrg(orgId);
      setProjects(projList || []);
      if (projList && projList.length > 0) {
        setSelectedProjectId(projList[0].id);
      } else {
        setSelectedProjectId("");
      }
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to load projects");
    }
  };

  const loadDeveloperProjectData = async (projectId: string) => {
    try {
      const [sni, eps, dels] = await Promise.all([
        api.developer.getSdkSnippets(projectId),
        api.developer.listWebhooks(projectId),
        api.developer.listDeliveries(projectId),
      ]);
      setSnippets(sni);
      setWebhooks(eps || []);
      setDeliveries(dels || []);
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to load project developer data");
    }
  };

  const handleCopy = async (id: string, text: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedKey(id);
      setTimeout(() => setCopiedKey(null), 2000);
    } catch {
      // Clipboard fallback ignored
    }
  };

  const toggleEventSelection = (ev: string) => {
    setNewEvents((prev) => (prev.includes(ev) ? prev.filter((e) => e !== ev) : [...prev, ev]));
  };

  const handleCreateWebhook = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedProjectId || newEvents.length === 0) return;
    setBusy(true);
    setErrorMsg(null);
    setBanner(null);
    try {
      const created = await api.developer.createWebhook(selectedProjectId, {
        url: newUrl,
        description: newDesc,
        events: newEvents,
      });
      setRevealedSecret(created.signingSecret);
      setVerifySecret(created.signingSecret);
      setNewUrl("");
      setNewDesc("");
      setBanner("Webhook endpoint registered with HMAC-SHA256 signing.");
      await loadDeveloperProjectData(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to create webhook");
    } finally {
      setBusy(false);
    }
  };

  const handleToggleWebhook = async (ep: any) => {
    if (!selectedProjectId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await api.developer.updateWebhook(selectedProjectId, ep.id, { active: !ep.active });
      await loadDeveloperProjectData(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to update webhook");
    } finally {
      setBusy(false);
    }
  };

  const handleRotateSecret = async (webhookId: string) => {
    if (!selectedProjectId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await api.developer.rotateWebhookSecret(selectedProjectId, webhookId);
      setRevealedSecret(res.signingSecret);
      setVerifySecret(res.signingSecret);
      setBanner("Webhook signing secret rotated.");
      await loadDeveloperProjectData(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to rotate webhook secret");
    } finally {
      setBusy(false);
    }
  };

  const handleDeleteWebhook = async (webhookId: string) => {
    if (!selectedProjectId) return;
    setBusy(true);
    setErrorMsg(null);
    try {
      await api.developer.deleteWebhook(selectedProjectId, webhookId);
      setBanner("Webhook endpoint deleted.");
      await loadDeveloperProjectData(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err?.message || "Failed to delete webhook");
    } finally {
      setBusy(false);
    }
  };

  const handleSendTestPing = async (webhookId: string) => {
    if (!selectedProjectId) return;
    setBusy(true);
    setErrorMsg(null);
    setBanner(null);
    try {
      const results = await api.developer.sendTestWebhook(selectedProjectId, {
        webhookId,
        eventType: "developer.webhook.test",
      });
      if (results && results.length > 0) {
        const first = results[0];
        setVerifyPayload(first.payloadJson || "");
        setVerifyHeader(first.signatureHeader || "");
        setBanner(
          `Test webhook ${first.status} (${first.httpStatus ? "HTTP " + first.httpStatus : first.errorMessage || "no response"})`
        );
      }
      await loadDeveloperProjectData(selectedProjectId);
    } catch (err: any) {
      setErrorMsg(err?.message || "Test webhook dispatch failed");
    } finally {
      setBusy(false);
    }
  };

  const handleVerifySignature = async (e: React.FormEvent) => {
    e.preventDefault();
    setBusy(true);
    setErrorMsg(null);
    try {
      const res = await api.developer.verifySignature({
        payload: verifyPayload,
        signatureHeader: verifyHeader,
        secret: verifySecret,
        toleranceSeconds: 0,
      });
      setVerifyResult(res);
    } catch (err: any) {
      setErrorMsg(err?.message || "Verification request failed");
    } finally {
      setBusy(false);
    }
  };

  const openApiOperations = useMemo(() => {
    if (!openApiSpec?.paths) return [];
    const list: { method: string; path: string; summary: string; tags: string[]; operationId: string }[] = [];
    for (const [path, methods] of Object.entries<any>(openApiSpec.paths)) {
      for (const [method, details] of Object.entries<any>(methods)) {
        if (!["get", "post", "put", "patch", "delete"].includes(method.toLowerCase())) continue;
        list.push({
          method: method.toUpperCase(),
          path,
          summary: details?.summary || details?.description || path,
          tags: details?.tags || ["General"],
          operationId: details?.operationId || "",
        });
      }
    }
    return list;
  }, [openApiSpec]);

  const openApiTags = useMemo(() => {
    const s = new Set<string>(["ALL"]);
    openApiOperations.forEach((op) => op.tags.forEach((tag) => s.add(tag)));
    return Array.from(s);
  }, [openApiOperations]);

  const filteredOperations = useMemo(() => {
    const q = openApiSearch.trim().toLowerCase();
    return openApiOperations.filter((op) => {
      const tagMatch = selectedTag === "ALL" || op.tags.includes(selectedTag);
      const searchMatch =
        !q ||
        op.path.toLowerCase().includes(q) ||
        op.summary.toLowerCase().includes(q) ||
        op.method.toLowerCase().includes(q);
      return tagMatch && searchMatch;
    });
  }, [openApiOperations, openApiSearch, selectedTag]);

  const methodBadgeClass = (method: string) => {
    switch (method) {
      case "GET":
        return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
      case "POST":
        return "bg-blue-500/15 text-blue-300 border-blue-500/30";
      case "PUT":
      case "PATCH":
        return "bg-amber-500/15 text-amber-300 border-amber-500/30";
      case "DELETE":
        return "bg-rose-500/15 text-rose-300 border-rose-500/30";
      default:
        return "bg-slate-700 text-slate-200 border-slate-600";
    }
  };

  if (loading) {
    return (
      <div className="flex items-center justify-center py-20 text-slate-400 text-sm">
        Loading Developer Portal...
      </div>
    );
  }

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="glass-panel p-6 rounded-2xl border border-slate-700/80 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="inline-flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-blue-400 mb-1">
            <Code2 className="w-4 h-4" />
            <span>Phase 8 • @umd-id/sdk</span>
          </div>
          <h1 className="text-2xl font-bold text-white">{t("developer.title")}</h1>
          <p className="text-sm text-slate-400 mt-1">{t("developer.subtitle")}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Link
            href="/playground/passkey"
            className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 transition-colors"
          >
            Passkey Playground
          </Link>
          <Link
            href="/playground/face"
            className="px-3.5 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-medium text-slate-200 border border-slate-700 transition-colors"
          >
            Face & PAD Playground
          </Link>
          <a
            href={`${(process.env.NEXT_PUBLIC_API_URL || "http://localhost:8080/api/v1").replace(/\/api\/v1\/?$/, "")}/swagger-ui/index.html`}
            target="_blank"
            rel="noreferrer"
            className="px-3.5 py-2 rounded-xl bg-blue-600/20 hover:bg-blue-600/30 text-xs font-semibold text-blue-300 border border-blue-500/30 inline-flex items-center gap-1.5 transition-colors"
          >
            <span>{t("developer.openSwagger")}</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>
      </div>

      {/* Banners */}
      {banner && (
        <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-sm flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{banner}</span>
        </div>
      )}
      {errorMsg && (
        <div className="p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-sm flex items-center gap-2">
          <AlertCircle className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Org & Project Bar */}
      {orgs.length === 0 ? (
        <div className="glass-panel p-8 rounded-2xl border border-slate-700/80 text-center space-y-4">
          <p className="text-sm text-slate-300">{t("developer.noOrgs")}</p>
          <Link
            href="/dashboard/organizations"
            className="inline-flex items-center gap-2 px-5 py-2.5 rounded-xl bg-blue-600 hover:bg-blue-500 text-white text-sm font-semibold"
          >
            <span>{t("developer.goToSaas")}</span>
          </Link>
        </div>
      ) : (
        <div className="glass-panel p-4 rounded-2xl border border-slate-700/80 flex flex-col sm:flex-row sm:items-center gap-4">
          <span className="text-xs font-semibold uppercase tracking-wider text-slate-400 shrink-0">
            {t("developer.selectOrgProj")}:
          </span>
          <select
            value={selectedOrgId}
            onChange={(e) => setSelectedOrgId(e.target.value)}
            className="bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-sm text-white"
          >
            {orgs.map((o) => (
              <option key={o.id} value={o.id}>
                {o.name} ({o.myRole})
              </option>
            ))}
          </select>
          <select
            value={selectedProjectId}
            onChange={(e) => setSelectedProjectId(e.target.value)}
            className="bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-sm text-white flex-1"
          >
            {projects.length === 0 && <option value="">No projects in organization</option>}
            {projects.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name} ({p.identifier} • {p.environment})
              </option>
            ))}
          </select>
        </div>
      )}

      {/* Navigation Tabs */}
      <div className="flex flex-wrap gap-2">
        <button
          type="button"
          onClick={() => setTab("sdk")}
          className={`px-4 py-2.5 rounded-xl text-xs font-semibold flex items-center gap-2 border transition-all ${
            tab === "sdk"
              ? "bg-blue-600/20 text-blue-300 border-blue-500/40"
              : "bg-slate-900/60 text-slate-400 border-slate-700/60 hover:text-white"
          }`}
        >
          <Terminal className="w-4 h-4" />
          <span>{t("developer.tabSdk")}</span>
        </button>
        <button
          type="button"
          onClick={() => setTab("webhooks")}
          className={`px-4 py-2.5 rounded-xl text-xs font-semibold flex items-center gap-2 border transition-all ${
            tab === "webhooks"
              ? "bg-blue-600/20 text-blue-300 border-blue-500/40"
              : "bg-slate-900/60 text-slate-400 border-slate-700/60 hover:text-white"
          }`}
        >
          <Webhook className="w-4 h-4" />
          <span>{t("developer.tabWebhooks")} ({webhooks.length})</span>
        </button>
        <button
          type="button"
          onClick={() => setTab("openapi")}
          className={`px-4 py-2.5 rounded-xl text-xs font-semibold flex items-center gap-2 border transition-all ${
            tab === "openapi"
              ? "bg-blue-600/20 text-blue-300 border-blue-500/40"
              : "bg-slate-900/60 text-slate-400 border-slate-700/60 hover:text-white"
          }`}
        >
          <BookOpen className="w-4 h-4" />
          <span>{t("developer.tabOpenApi")} ({openApiOperations.length})</span>
        </button>
      </div>

      {/* TAB 1: SDK Quickstart (<10 lines) */}
      {tab === "sdk" && snippets && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <div className="glass-panel p-4 rounded-2xl border border-slate-700/80">
              <div className="text-[11px] uppercase text-slate-400 font-semibold">Project UUID</div>
              <div className="text-xs font-mono text-blue-300 mt-1 break-all">{snippets.projectId}</div>
            </div>
            <div className="glass-panel p-4 rounded-2xl border border-slate-700/80">
              <div className="text-[11px] uppercase text-slate-400 font-semibold">SDK Package</div>
              <div className="text-xs font-mono text-emerald-300 mt-1">{snippets.packageName} • npm install @umd-id/sdk</div>
            </div>
            <div className="glass-panel p-4 rounded-2xl border border-slate-700/80">
              <div className="text-[11px] uppercase text-slate-400 font-semibold">Environment</div>
              <div className="text-xs font-mono text-purple-300 mt-1">{snippets.environment} ({snippets.projectIdentifier})</div>
            </div>
          </div>

          {[
            { id: "ts", title: "1. TypeScript / JavaScript SDK (<10 lines Passkey + Face Auth)", code: snippets.typescriptQuickstart },
            { id: "react", title: "2. Next.js / React Biometric Components (@umd-id/sdk/react)", code: snippets.reactComponentSnippet },
            { id: "wh", title: "3. Backend HMAC-SHA256 Webhook Verifier (@umd-id/sdk/webhooks)", code: snippets.webhookVerifierSnippet },
          ].map((block) => (
            <div key={block.id} className="glass-panel rounded-2xl border border-slate-700/80 overflow-hidden">
              <div className="px-5 py-3 bg-slate-900/80 border-b border-slate-800 flex items-center justify-between">
                <span className="text-xs font-semibold text-slate-200">{block.title}</span>
                <button
                  type="button"
                  onClick={() => handleCopy(block.id, block.code)}
                  className="text-xs text-blue-400 hover:text-blue-300 inline-flex items-center gap-1.5"
                >
                  <Copy className="w-3.5 h-3.5" />
                  <span>{copiedKey === block.id ? "Copied!" : "Copy"}</span>
                </button>
              </div>
              <pre className="p-4 text-xs font-mono text-slate-200 overflow-x-auto leading-relaxed bg-slate-950/70">
                {block.code}
              </pre>
            </div>
          ))}
        </div>
      )}

      {/* TAB 2: Webhooks & HMAC-SHA256 */}
      {tab === "webhooks" && selectedProjectId && (
        <div className="space-y-6">
          {revealedSecret && (
            <div className="p-4 rounded-2xl bg-amber-500/10 border border-amber-500/40 space-y-2">
              <div className="text-xs font-semibold text-amber-300">{t("developer.secretOnceBanner")}</div>
              <div className="flex items-center justify-between gap-2 bg-slate-950/90 px-3 py-2 rounded-xl border border-amber-500/30">
                <code className="text-xs font-mono text-amber-200 break-all">{revealedSecret}</code>
                <button
                  type="button"
                  onClick={() => handleCopy("whsec", revealedSecret)}
                  className="text-xs text-amber-300 hover:text-amber-200 shrink-0 inline-flex items-center gap-1"
                >
                  <Copy className="w-3.5 h-3.5" />
                  <span>{copiedKey === "whsec" ? "Copied!" : "Copy"}</span>
                </button>
              </div>
            </div>
          )}

          {/* Register Form */}
          <form onSubmit={handleCreateWebhook} className="glass-panel p-5 rounded-2xl border border-slate-700/80 space-y-4">
            <h2 className="text-sm font-bold text-white flex items-center gap-2">
              <Plus className="w-4 h-4 text-blue-400" />
              <span>{t("developer.registerWebhook")}</span>
            </h2>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <input
                type="url"
                required
                placeholder={t("developer.webhookUrl")}
                value={newUrl}
                onChange={(e) => setNewUrl(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white"
              />
              <input
                type="text"
                placeholder={t("developer.webhookDesc")}
                value={newDesc}
                onChange={(e) => setNewDesc(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded-xl px-3.5 py-2.5 text-sm text-white"
              />
            </div>
            <div>
              <div className="text-xs font-semibold text-slate-400 mb-2">{t("developer.events")}</div>
              <div className="flex flex-wrap gap-2">
                {ALL_WEBHOOK_EVENTS.map((ev) => {
                  const selected = newEvents.includes(ev);
                  return (
                    <button
                      type="button"
                      key={ev}
                      onClick={() => toggleEventSelection(ev)}
                      className={`px-2.5 py-1 rounded-lg text-[11px] font-mono border transition-colors ${
                        selected
                          ? "bg-blue-600/20 text-blue-300 border-blue-500/40"
                          : "bg-slate-900 text-slate-400 border-slate-700"
                      }`}
                    >
                      {ev}
                    </button>
                  );
                })}
              </div>
            </div>
            <button
              type="submit"
              disabled={busy || newEvents.length === 0}
              className="px-4 py-2 rounded-xl bg-blue-600 hover:bg-blue-500 disabled:opacity-50 text-white text-xs font-semibold"
            >
              {t("developer.createWebhookBtn")}
            </button>
          </form>

          {/* Registered Endpoints */}
          <div className="glass-panel p-5 rounded-2xl border border-slate-700/80 space-y-3">
            <h3 className="text-sm font-bold text-white">
              {t("developer.endpoints")} ({webhooks.length})
            </h3>
            {webhooks.length === 0 ? (
              <p className="text-xs text-slate-400">No webhooks configured for this project yet.</p>
            ) : (
              <div className="space-y-3">
                {webhooks.map((ep) => (
                  <div
                    key={ep.id}
                    className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3"
                  >
                    <div className="space-y-1">
                      <div className="flex items-center gap-2 flex-wrap">
                        <span className="text-xs font-mono text-white font-semibold break-all">{ep.url}</span>
                        <span
                          className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                            ep.active ? "bg-emerald-500/15 text-emerald-300" : "bg-slate-700 text-slate-400"
                          }`}
                        >
                          {ep.active ? "ACTIVE" : "PAUSED"}
                        </span>
                        <span className="text-[11px] font-mono text-slate-400">{ep.secretPrefix}...</span>
                      </div>
                      {ep.description && <p className="text-xs text-slate-400">{ep.description}</p>}
                      <div className="flex flex-wrap gap-1 pt-1">
                        {(ep.events || []).map((ev: string) => (
                          <span key={ev} className="px-2 py-0.5 rounded bg-slate-800 text-[10px] font-mono text-blue-300">
                            {ev}
                          </span>
                        ))}
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-2 shrink-0">
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handleSendTestPing(ep.id)}
                        className="px-3 py-1.5 rounded-lg bg-blue-600/20 hover:bg-blue-600/30 text-blue-300 border border-blue-500/30 text-xs font-medium inline-flex items-center gap-1"
                      >
                        <Send className="w-3.5 h-3.5" />
                        <span>{t("developer.testPing")}</span>
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handleToggleWebhook(ep)}
                        className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 text-xs"
                      >
                        {ep.active ? "Pause" : "Resume"}
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handleRotateSecret(ep.id)}
                        className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-amber-300 border border-slate-700 text-xs inline-flex items-center gap-1"
                      >
                        <RotateCw className="w-3.5 h-3.5" />
                        <span>{t("developer.rotateSecret")}</span>
                      </button>
                      <button
                        type="button"
                        disabled={busy}
                        onClick={() => handleDeleteWebhook(ep.id)}
                        aria-label="Delete webhook"
                        className="p-1.5 rounded-lg bg-rose-500/10 hover:bg-rose-500/20 text-rose-400 border border-rose-500/20"
                      >
                        <Trash2 className="w-4 h-4" />
                      </button>
                    </div>
                  </div>
                ))}
              </div>
            )}
          </div>

          {/* Interactive HMAC Verifier */}
          <form onSubmit={handleVerifySignature} className="glass-panel p-5 rounded-2xl border border-slate-700/80 space-y-3">
            <h3 className="text-sm font-bold text-white flex items-center gap-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>{t("developer.verifyTitle")}</span>
            </h3>
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              <input
                type="text"
                placeholder="Signing Secret (whsec_...)"
                value={verifySecret}
                onChange={(e) => setVerifySecret(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-xs font-mono text-white"
              />
              <input
                type="text"
                placeholder="X-UMD-Signature (t=...,v1=...)"
                value={verifyHeader}
                onChange={(e) => setVerifyHeader(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-xs font-mono text-white"
              />
            </div>
            <textarea
              rows={3}
              value={verifyPayload}
              onChange={(e) => setVerifyPayload(e.target.value)}
              className="w-full bg-slate-900 border border-slate-700 rounded-xl px-3 py-2 text-xs font-mono text-slate-200"
            />
            <div className="flex items-center gap-4 flex-wrap">
              <button
                type="submit"
                disabled={busy}
                className="px-4 py-2 rounded-xl bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold"
              >
                {t("developer.verifyBtn")}
              </button>
              {verifyResult && (
                <span className={`text-xs font-semibold ${verifyResult.valid ? "text-emerald-400" : "text-rose-400"}`}>
                  {verifyResult.valid ? "VALID" : "INVALID"} — {verifyResult.reason}
                </span>
              )}
            </div>
          </form>

          {/* Delivery Audit Table */}
          <div className="glass-panel p-5 rounded-2xl border border-slate-700/80 space-y-3">
            <h3 className="text-sm font-bold text-white">
              {t("developer.deliveries")} ({deliveries.length})
            </h3>
            {deliveries.length === 0 ? (
              <p className="text-xs text-slate-400">No webhook deliveries dispatched yet.</p>
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left text-xs">
                  <thead>
                    <tr className="border-b border-slate-800 text-slate-400">
                      <th className="py-2 pr-3">Event</th>
                      <th className="py-2 pr-3">Status</th>
                      <th className="py-2 pr-3">HTTP / Duration</th>
                      <th className="py-2 pr-3">X-UMD-Signature</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/70">
                    {deliveries.map((d) => (
                      <tr key={d.id}>
                        <td className="py-2.5 pr-3 font-mono text-slate-200">{d.eventType}</td>
                        <td className="py-2.5 pr-3">
                          <span
                            className={`px-2 py-0.5 rounded-full text-[10px] font-bold ${
                              d.status === "DELIVERED"
                                ? "bg-emerald-500/15 text-emerald-300"
                                : "bg-rose-500/15 text-rose-300"
                            }`}
                          >
                            {d.status}
                          </span>
                        </td>
                        <td className="py-2.5 pr-3 text-slate-300 font-mono">
                          {d.httpStatus ?? "ERR"} • {d.durationMs}ms
                        </td>
                        <td className="py-2.5 pr-3 font-mono text-slate-400 max-w-md truncate">
                          {d.signatureHeader}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </div>
        </div>
      )}

      {/* TAB 3: Interactive OpenAPI Explorer */}
      {tab === "openapi" && (
        <div className="glass-panel p-5 rounded-2xl border border-slate-700/80 space-y-4">
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div>
              <h2 className="text-base font-bold text-white">
                {openApiSpec?.info?.title || "UMD ID OpenAPI 3.0 Specification"}
              </h2>
              <p className="text-xs text-slate-400">
                Version {openApiSpec?.info?.version || "1.0.0"} • {openApiOperations.length} documented operations
              </p>
            </div>
            <div className="flex flex-wrap gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-2.5" />
                <input
                  type="text"
                  placeholder="Search endpoints..."
                  value={openApiSearch}
                  onChange={(e) => setOpenApiSearch(e.target.value)}
                  className="bg-slate-900 border border-slate-700 rounded-xl pl-8 pr-3 py-1.5 text-xs text-white"
                />
              </div>
              <select
                value={selectedTag}
                onChange={(e) => setSelectedTag(e.target.value)}
                className="bg-slate-900 border border-slate-700 rounded-xl px-3 py-1.5 text-xs text-white"
              >
                {openApiTags.map((tg) => (
                  <option key={tg} value={tg}>
                    {tg}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div className="divide-y divide-slate-800/80 max-h-[540px] overflow-y-auto pr-1">
            {filteredOperations.map((op, idx) => (
              <div key={`${op.method}-${op.path}-${idx}`} className="py-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-2.5 min-w-0">
                  <span
                    className={`px-2 py-0.5 rounded-md text-[10px] font-bold font-mono border shrink-0 w-16 text-center ${methodBadgeClass(
                      op.method
                    )}`}
                  >
                    {op.method}
                  </span>
                  <code className="text-xs font-mono text-slate-200 truncate">{op.path}</code>
                </div>
                <div className="text-xs text-slate-400 sm:text-right truncate">{op.summary}</div>
              </div>
            ))}
          </div>
        </div>
      )}
    </div>
  );
}
