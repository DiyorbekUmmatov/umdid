"use client";

import React, { useEffect, useState } from "react";
import { CheckCircle2, XCircle } from "lucide-react";
import { api } from "@/lib/api";
import { useTranslation } from "@/lib/i18n";
import { PageHeader, Segmented } from "@/components/PageHeader";
import { formatDateTime, label } from "@/lib/format";

const RISK_BADGE: Record<string, string> = {
  CRITICAL: "badge-danger",
  HIGH: "badge-warning",
  MEDIUM: "badge-warning",
};

const SEVERITY_BADGE: Record<string, string> = {
  CRITICAL: "badge-danger",
  HIGH: "badge-warning",
  WARNING: "badge-warning",
};

export default function ActivityPage() {
  const { t, locale } = useTranslation();
  const [history, setHistory] = useState<any[]>([]);
  const [events, setEvents] = useState<any[]>([]);
  const [tab, setTab] = useState<"logins" | "events">("logins");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      api.security.getLoginHistory().catch(() => []),
      api.security.getEvents().catch(() => []),
    ]).then(([h, e]) => {
      setHistory(h);
      setEvents(e);
      setLoading(false);
    });
  }, []);

  const rows = tab === "logins" ? history : events;

  return (
    <div className="max-w-4xl">
      <PageHeader
        title={t("activity.title")}
        subtitle={t("activity.subtitle")}
        actions={
          <Segmented
            value={tab}
            onChange={setTab}
            options={[
              { value: "logins", label: t("activity.logins") },
              { value: "events", label: t("activity.events") },
            ]}
          />
        }
      />

      <div className="surface rounded-2xl">
        {loading ? (
          <p className="p-6 text-sm text-fg-subtle">{t("common.loading")}</p>
        ) : rows.length === 0 ? (
          <p className="p-6 text-sm text-fg-subtle">{tab === "logins" ? t("activity.noLogins") : t("activity.noEvents")}</p>
        ) : tab === "logins" ? (
          <ul className="divide-y divide-line">
            {history.map((h) => (
              <li key={h.id} className="flex items-start justify-between gap-4 px-6 py-4">
                <div className="flex min-w-0 items-start gap-3">
                  {h.success ? (
                    <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400" />
                  ) : (
                    <XCircle className="mt-0.5 h-4 w-4 shrink-0 text-red-400" />
                  )}
                  <div className="min-w-0 space-y-1">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="text-sm font-semibold text-fg">{label(t, "activity.method", h.authMethod)}</span>
                      <span className={`badge ${h.success ? "badge-success" : "badge-danger"}`}>
                        {h.success ? t("activity.success") : t("activity.failed")}
                      </span>
                      {h.riskLevel && h.riskLevel !== "LOW" && (
                        <span className={`badge ${RISK_BADGE[h.riskLevel] ?? "badge-neutral"}`}>
                          {t("activity.risk")}: {label(t, "activity.level", h.riskLevel)}
                          {typeof h.riskScore === "number" ? ` · ${h.riskScore}` : ""}
                        </span>
                      )}
                      {h.escalated && <span className="badge badge-neutral">{t("activity.escalated")}</span>}
                    </div>
                    <p className="text-xs text-fg-subtle">
                      {[h.ipAddress, h.location, h.failureReason].filter(Boolean).join(" · ")}
                    </p>
                    {h.riskFactors && <p className="break-all font-mono text-[11px] text-fg-subtle">{h.riskFactors}</p>}
                  </div>
                </div>
                <time className="shrink-0 text-xs tabular-nums text-fg-subtle">{formatDateTime(h.createdAt, locale)}</time>
              </li>
            ))}
          </ul>
        ) : (
          <ul className="divide-y divide-line">
            {events.map((e) => (
              <li key={e.id} className="flex items-start justify-between gap-4 px-6 py-4">
                <div className="min-w-0 space-y-1">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="text-sm font-semibold text-fg">{label(t, "activity.event", e.eventType)}</span>
                    {e.severity && e.severity !== "INFO" && (
                      <span className={`badge ${SEVERITY_BADGE[e.severity] ?? "badge-neutral"}`}>
                        {label(t, "activity.level", e.severity)}
                      </span>
                    )}
                  </div>
                  {e.description && <p className="text-xs text-fg-muted">{e.description}</p>}
                  {e.metadataJson && <p className="break-all font-mono text-[11px] text-fg-subtle">{e.metadataJson}</p>}
                </div>
                <time className="shrink-0 text-xs tabular-nums text-fg-subtle">{formatDateTime(e.createdAt, locale)}</time>
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}
