"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Fingerprint, ScanFace, AlertTriangle, ArrowRight, type LucideIcon } from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { api } from "@/lib/api";
import { cn } from "@/lib/utils";

function PageHeader({ title, subtitle }: { title: string; subtitle?: string }) {
  return (
    <div className="mb-8">
      <h1 className="text-2xl font-bold text-fg">{title}</h1>
      {subtitle && <p className="mt-1 text-sm text-fg-muted">{subtitle}</p>}
    </div>
  );
}

function ScoreMeter({ score, label, status }: { score: number; label: string; status: string }) {
  const tone = score >= 80 ? "bg-emerald-400" : score >= 50 ? "bg-amber-400" : "bg-red-400";
  return (
    <div className="surface rounded-xl p-5">
      <div className="flex items-baseline justify-between">
        <p className="text-xs font-medium text-fg-muted">{label}</p>
        <p className="text-xs text-fg-subtle">{status}</p>
      </div>
      <p className="display mt-2 text-3xl font-bold tabular-nums text-fg">
        {score}
        <span className="text-base font-semibold text-fg-subtle">/100</span>
      </p>
      <div className="mt-4 h-1.5 overflow-hidden rounded-full bg-neutral-800">
        <div className={cn("h-full rounded-full transition-all", tone)} style={{ width: `${Math.min(100, Math.max(0, score))}%` }} />
      </div>
    </div>
  );
}

function MethodCard({
  icon: Icon,
  title,
  hint,
  active,
  statusLabel,
  href,
  cta,
}: {
  icon: LucideIcon;
  title: string;
  hint: string;
  active: boolean;
  statusLabel: string;
  href: string;
  cta: string;
}) {
  return (
    <div className="surface flex flex-col rounded-xl p-5">
      <div className="flex items-start justify-between gap-3">
        <div className="icon-tile">
          <Icon className="h-[18px] w-[18px]" strokeWidth={1.75} />
        </div>
        <span className={cn("badge", active ? "badge-success" : "badge-neutral")}>
          <span className={cn("h-1.5 w-1.5 rounded-full", active ? "bg-emerald-400" : "bg-neutral-500")} />
          {statusLabel}
        </span>
      </div>
      <h3 className="mt-4 text-base font-bold text-fg">{title}</h3>
      <p className="mt-1 flex-1 text-sm text-fg-muted">{hint}</p>
      <Link href={href} className="btn btn-secondary btn-sm mt-5 self-start">
        {cta}
      </Link>
    </div>
  );
}

const METHOD_LABEL: Record<string, string> = {
  PASSKEY: "Passkey",
  FACE: "Face",
  PASSWORD: "Password",
  RECOVERY: "Recovery",
};

export default function DashboardOverviewPage() {
  const { t } = useTranslation();

  const [user, setUser] = useState<any>(null);
  const [overview, setOverview] = useState<any>(null);
  const [recentLogins, setRecentLogins] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      api.users.getMe().catch(() => null),
      api.security.getOverview().catch(() => null),
      api.security.getLoginHistory().catch(() => []),
    ]).then(([u, o, lh]) => {
      setUser(u);
      setOverview(o);
      setRecentLogins((lh || []).slice(0, 6));
      setLoading(false);
    });
  }, []);

  const score: number = overview?.score ?? 0;
  const scoreStatus = score >= 80 ? t("dashboard.scoreHigh") : score >= 50 ? t("dashboard.scoreGood") : t("dashboard.scoreLow");

  return (
    <div>
      <PageHeader
        title={`${t("dashboard.welcome")}${user?.firstName ? `, ${user.firstName}` : ""}`}
        subtitle={t("dashboard.overviewSubtitle")}
      />

      <div className="grid gap-4 lg:grid-cols-3">
        <ScoreMeter score={loading ? 0 : score} label={t("dashboard.securityScore")} status={loading ? "" : scoreStatus} />
        <MethodCard
          icon={Fingerprint}
          title={t("dashboard.passkeys")}
          hint={t("dashboard.passkeyHint")}
          active={!!overview?.hasPasskeys}
          statusLabel={
            overview?.hasPasskeys ? `${overview.passkeyCount} · ${t("dashboard.configured")}` : t("dashboard.notConfigured")
          }
          href="/setup/passkey"
          cta={overview?.hasPasskeys ? t("dashboard.manage") : t("dashboard.setUp")}
        />
        <MethodCard
          icon={ScanFace}
          title={t("dashboard.faceVerification")}
          hint={t("dashboard.faceHint")}
          active={!!overview?.hasFaceRecognition}
          statusLabel={overview?.hasFaceRecognition ? t("dashboard.enrolled") : t("dashboard.notConfigured")}
          href="/setup/face"
          cta={overview?.hasFaceRecognition ? t("dashboard.manage") : t("dashboard.setUp")}
        />
      </div>

      {overview?.recommendations?.length > 0 && (
        <div className="alert alert-warning mt-4 text-sm">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-fg-subtle" />
          <div>
            <p className="font-semibold text-amber-100">{t("dashboard.recommendations")}</p>
            <ul className="mt-1.5 list-disc space-y-1 pl-4 text-amber-200/90">
              {overview.recommendations.map((rec: string, i: number) => (
                <li key={i}>{rec}</li>
              ))}
            </ul>
          </div>
        </div>
      )}

      <div className="surface mt-8 overflow-hidden rounded-xl">
        <div className="flex items-center justify-between border-b border-line px-5 py-3.5">
          <h2 className="text-sm font-semibold text-fg" style={{ fontFamily: "inherit", letterSpacing: 0 }}>
            {t("dashboard.recentLogins")}
          </h2>
          <Link href="/dashboard/activity" className="inline-flex items-center gap-1 text-xs font-medium text-fg-muted hover:text-fg">
            {t("dashboard.viewAll")}
            <ArrowRight className="h-3.5 w-3.5" />
          </Link>
        </div>

        {recentLogins.length === 0 ? (
          <p className="px-5 py-10 text-center text-sm text-fg-subtle">{loading ? "…" : t("dashboard.noLogins")}</p>
        ) : (
          <table className="w-full text-sm">
            <tbody className="divide-y divide-line">
              {recentLogins.map((lh) => (
                <tr key={lh.id} className="hover:bg-surface-raised/50">
                  <td className="px-5 py-3">
                    <span className="badge badge-neutral font-mono">{METHOD_LABEL[lh.authMethod] ?? lh.authMethod}</span>
                  </td>
                  <td className="px-2 py-3 text-fg-muted">{lh.location || lh.ipAddress || "—"}</td>
                  <td className="hidden px-2 py-3 text-xs tabular-nums text-fg-subtle sm:table-cell">
                    {new Date(lh.createdAt).toLocaleString()}
                  </td>
                  <td className="px-5 py-3 text-right">
                    <span
                      className={cn(
                        "inline-flex items-center gap-1.5 text-xs font-medium",
                        lh.success ? "text-emerald-300" : "text-red-300"
                      )}
                    >
                      <span className={cn("h-1.5 w-1.5 rounded-full", lh.success ? "bg-emerald-400" : "bg-red-400")} />
                      {lh.success ? t("dashboard.success") : t("dashboard.failed")}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
