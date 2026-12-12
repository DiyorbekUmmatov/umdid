"use client";

import React, { useEffect, useState } from "react";
import { AlertCircle, Ban, CheckCircle2, Globe, LogOut, RefreshCw, ShieldAlert, ShieldCheck, ShieldX, Trash2 } from "lucide-react";
import { api } from "@/lib/api";
import { useTranslation } from "@/lib/i18n";
import { PageHeader } from "@/components/PageHeader";
import { formatDateTime, label } from "@/lib/format";

const RISK_BADGE: Record<string, string> = {
  CRITICAL: "badge-danger",
  HIGH: "badge-warning",
  MEDIUM: "badge-warning",
};

const TRUST_BADGE: Record<string, string> = {
  TRUSTED: "badge-success",
  RECOGNIZED: "badge-warning",
};

export default function DevicesPage() {
  const { t, locale } = useTranslation();
  const [sessions, setSessions] = useState<any[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    loadDevices();
  }, []);

  const loadDevices = async () => {
    setLoading(true);
    try {
      const [s, d] = await Promise.all([
        api.security.getSessions().catch(() => []),
        api.security.getDevices().catch(() => []),
      ]);
      setSessions(s);
      setDevices(d);
    } finally {
      setLoading(false);
    }
  };

  const run = async (action: () => Promise<unknown>, done: string) => {
    setActionMsg(null);
    setErrorMsg(null);
    try {
      await action();
      setActionMsg(done);
      await loadDevices();
    } catch (err: any) {
      setErrorMsg(err?.message || t("common.error"));
    }
  };

  const handleLogoutAll = async () => {
    if (!confirm(t("devices.logoutAllConfirm"))) return;
    try {
      await api.security.logoutAll();
      window.location.href = "/login";
    } catch (err: any) {
      setErrorMsg(err?.message || t("common.error"));
    }
  };

  return (
    <div className="max-w-4xl space-y-6">
      <PageHeader
        title={t("devices.title")}
        subtitle={t("devices.subtitle")}
        actions={
          <>
            <button onClick={loadDevices} disabled={loading} className="btn btn-secondary btn-sm">
              <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
              {t("common.refresh")}
            </button>
            <button onClick={handleLogoutAll} className="btn btn-danger btn-sm">
              <LogOut className="h-3.5 w-3.5" />
              {t("devices.logoutAll")}
            </button>
          </>
        }
      />

      {actionMsg && (
        <div className="alert alert-success" role="status">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{actionMsg}</span>
        </div>
      )}
      {errorMsg && (
        <div className="alert alert-error" role="alert">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Sessions */}
      <section className="surface rounded-2xl">
        <h2 className="border-b border-line px-6 py-4 text-sm font-bold text-fg">
          {t("devices.sessions")} <span className="font-normal text-fg-subtle">· {sessions.length}</span>
        </h2>
        {sessions.length === 0 ? (
          <p className="px-6 py-5 text-sm text-fg-subtle">{loading ? t("common.loading") : t("devices.noSessions")}</p>
        ) : (
          <ul className="divide-y divide-line">
            {sessions.map((s) => (
              <li key={s.id} className="flex flex-col justify-between gap-3 px-6 py-4 sm:flex-row sm:items-center">
                <div className="flex items-center gap-3">
                  <div className="icon-tile">
                    <Globe className="h-4 w-4" />
                  </div>
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-fg">{s.deviceName || t("devices.webClient")}</span>
                      {s.riskLevel && s.riskLevel !== "LOW" && (
                        <span className={`badge ${RISK_BADGE[s.riskLevel] ?? "badge-neutral"}`}>
                          {t("activity.risk")}: {label(t, "activity.level", s.riskLevel)}
                        </span>
                      )}
                    </div>
                    <p className="text-xs text-fg-subtle">
                      {[s.ipAddress, s.lastActiveAt && `${t("devices.lastActive")} ${formatDateTime(s.lastActiveAt, locale)}`]
                        .filter(Boolean)
                        .join(" · ")}
                    </p>
                  </div>
                </div>
                <button
                  onClick={() => run(() => api.security.revokeSession(s.id), t("devices.sessionRevoked"))}
                  className="btn btn-secondary btn-sm self-start sm:self-center"
                >
                  {t("devices.signOut")}
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      {/* Devices */}
      <section className="surface rounded-2xl">
        <h2 className="border-b border-line px-6 py-4 text-sm font-bold text-fg">
          {t("devices.devices")} <span className="font-normal text-fg-subtle">· {devices.length}</span>
        </h2>
        {devices.length === 0 ? (
          <p className="px-6 py-5 text-sm text-fg-subtle">{loading ? t("common.loading") : t("devices.noDevices")}</p>
        ) : (
          <ul className="divide-y divide-line">
            {devices.map((d) => {
              const status = String(d.trustLevel || (d.isTrusted ? "TRUSTED" : "UNTRUSTED")).toUpperCase();
              const Icon = status === "TRUSTED" ? ShieldCheck : status === "RECOGNIZED" ? ShieldAlert : ShieldX;
              return (
                <li key={d.id} className="flex flex-col justify-between gap-3 px-6 py-4 sm:flex-row sm:items-center">
                  <div className="flex items-start gap-3">
                    <div className="icon-tile mt-0.5">
                      <Icon className={`h-4 w-4 ${status === "TRUSTED" ? "text-emerald-400" : status === "RECOGNIZED" ? "" : "text-red-400"}`} />
                    </div>
                    <div className="min-w-0 space-y-0.5">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="text-sm font-semibold text-fg">{d.deviceName || t("devices.browser")}</span>
                        <span className={`badge ${TRUST_BADGE[status] ?? "badge-danger"}`}>{label(t, "devices.trust", status)}</span>
                      </div>
                      <p className="text-xs text-fg-subtle">
                        {[d.operatingSystem, d.browser, d.lastIp].filter(Boolean).join(" · ")}
                      </p>
                      {d.lastSeenAt && (
                        <p className="text-xs text-fg-subtle">
                          {t("devices.lastSeen")} {formatDateTime(d.lastSeenAt, locale)}
                        </p>
                      )}
                    </div>
                  </div>

                  <div className="flex shrink-0 items-center gap-2">
                    {d.isTrusted ? (
                      <button
                        onClick={() => run(() => api.security.untrustDevice(d.id), t("devices.untrusted"))}
                        className="btn btn-secondary btn-sm"
                      >
                        <Ban className="h-3.5 w-3.5" />
                        {t("devices.untrust")}
                      </button>
                    ) : (
                      <button
                        onClick={() => run(() => api.security.trustDevice(d.id), t("devices.trustedOk"))}
                        className="btn btn-secondary btn-sm"
                      >
                        <CheckCircle2 className="h-3.5 w-3.5" />
                        {t("devices.trustAction")}
                      </button>
                    )}
                    {status !== "REVOKED" && (
                      <button
                        onClick={() => run(() => api.security.revokeDevice(d.id), t("devices.revoked"))}
                        className="btn btn-ghost btn-sm hover:text-red-300"
                      >
                        <Trash2 className="h-3.5 w-3.5" />
                        {t("devices.revoke")}
                      </button>
                    )}
                  </div>
                </li>
              );
            })}
          </ul>
        )}
      </section>
    </div>
  );
}
