"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { AlertCircle, AlertTriangle, CheckCircle2, Copy, Fingerprint, KeyRound, Plus, RefreshCw, ScanFace, ShieldAlert, Trash2 } from "lucide-react";
import { api, getStableDeviceFingerprint, type SecurityRiskAssessmentDto } from "@/lib/api";
import { performPasskeyRegistration, isPasskeySupported } from "@/lib/webauthn";
import { useTranslation } from "@/lib/i18n";
import { PageHeader } from "@/components/PageHeader";
import { formatDate, label } from "@/lib/format";

const RISK_BADGE: Record<string, string> = {
  CRITICAL: "badge-danger",
  HIGH: "badge-warning",
  MEDIUM: "badge-warning",
  LOW: "badge-success",
};

function Stat({ label, value, tone }: { label: string; value: React.ReactNode; tone?: "warn" | "danger" }) {
  return (
    <div className="rounded-xl border border-line bg-surface-sunken p-3.5">
      <p className="text-xs text-fg-subtle">{label}</p>
      <p
        className={`mt-1 text-lg font-bold tabular-nums ${
          tone === "danger" ? "text-red-300" : tone === "warn" ? "text-amber-300" : "text-fg"
        }`}
      >
        {value}
      </p>
    </div>
  );
}

function Card({
  icon: Icon,
  title,
  subtitle,
  action,
  children,
}: {
  icon: React.ElementType;
  title: string;
  subtitle: string;
  action?: React.ReactNode;
  children?: React.ReactNode;
}) {
  return (
    <section className="surface rounded-2xl">
      <div className="flex flex-wrap items-center justify-between gap-3 px-6 py-5">
        <div className="flex items-center gap-3">
          <div className="icon-tile h-10 w-10">
            <Icon className="h-5 w-5" strokeWidth={1.75} />
          </div>
          <div>
            <h2 className="text-sm font-bold text-fg">{title}</h2>
            <p className="text-xs text-fg-subtle">{subtitle}</p>
          </div>
        </div>
        {action && <div className="flex flex-wrap items-center gap-2">{action}</div>}
      </div>
      {children && <div className="border-t border-line px-6 py-5">{children}</div>}
    </section>
  );
}

export default function SecurityPage() {
  const { t, locale } = useTranslation();
  const [overview, setOverview] = useState<any>(null);
  const [risk, setRisk] = useState<SecurityRiskAssessmentDto | null>(null);
  const [recovery, setRecovery] = useState<any>(null);
  const [batch, setBatch] = useState<any>(null);
  const [busy, setBusy] = useState(false);
  const [copied, setCopied] = useState(false);
  const [passkeys, setPasskeys] = useState<any[]>([]);
  const [face, setFace] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    loadAll();
  }, []);

  const loadAll = async () => {
    setLoading(true);
    const fp = getStableDeviceFingerprint();
    try {
      const [o, r, p, f, rec] = await Promise.all([
        api.security.getOverview(fp).catch(() => null),
        api.security.getRiskAssessment(fp).catch(() => null),
        api.passkeys.listPasskeys().catch(() => []),
        api.face.getStatus().catch(() => null),
        api.security.getRecoveryStatus().catch(() => null),
      ]);
      setOverview(o);
      setRisk(r);
      setPasskeys(p);
      setFace(f);
      setRecovery(rec);
    } finally {
      setLoading(false);
    }
  };

  const guard = async (action: () => Promise<void>) => {
    setMsg(null);
    setError(null);
    try {
      await action();
    } catch (err: any) {
      setError(err?.message || t("common.error"));
    }
  };

  const handleGenerateBackupCodes = () =>
    guard(async () => {
      if (recovery?.activeBackupCodeCount > 0 && !confirm(t("securityPage.rotateConfirm"))) return;
      setBusy(true);
      setCopied(false);
      try {
        setBatch(await api.security.generateBackupCodes());
        setMsg(t("securityPage.codesGenerated"));
        await loadAll();
      } finally {
        setBusy(false);
      }
    });

  const handleReplacePasskey = () =>
    guard(async () => {
      if (!(await isPasskeySupported())) {
        setError(t("securityPage.passkeyUnsupported"));
        return;
      }
      setBusy(true);
      try {
        const init = await api.security.initiateDeviceReplacement({ reason: "Passkey replacement from security settings" });
        const attestation = await performPasskeyRegistration(init.passkeyRegistrationOptions);
        await api.security.completeDeviceReplacement({
          ceremonyToken: init.ceremonyToken,
          passkeyRegistration: attestation,
          revokeOtherPasskeys: passkeys.length > 0,
          deviceFingerprint: getStableDeviceFingerprint(),
          deviceName: "Replacement passkey",
        });
        setMsg(t("securityPage.passkeyReplaced"));
        await loadAll();
      } finally {
        setBusy(false);
      }
    });

  const handleRevokePasskey = (id: string) =>
    guard(async () => {
      if (!confirm(t("securityPage.revokePasskeyConfirm"))) return;
      await api.passkeys.revokePasskey(id);
      setMsg(t("securityPage.passkeyRevoked"));
      await loadAll();
    });

  const handleDeleteFace = () =>
    guard(async () => {
      if (!confirm(t("face.setup.deleteConfirm"))) return;
      await api.face.deleteProfile();
      setMsg(t("face.setup.deleted"));
      await loadAll();
    });

  const passwordFallbackOff = recovery?.policyMode === "HIGH_SECURITY" || recovery?.allowPasswordFallback === false;
  const codes = recovery?.activeBackupCodeCount ?? 0;

  return (
    <div className="max-w-4xl space-y-6">
      <PageHeader
        title={t("securityPage.title")}
        subtitle={t("securityPage.subtitle")}
        actions={
          <button onClick={loadAll} disabled={loading} className="btn btn-secondary btn-sm">
            <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
            {t("common.refresh")}
          </button>
        }
      />

      {msg && (
        <div className="alert alert-success" role="status">
          <CheckCircle2 className="h-4 w-4 shrink-0" />
          <span>{msg}</span>
        </div>
      )}
      {error && (
        <div className="alert alert-error" role="alert">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{error}</span>
        </div>
      )}

      {/* Risk */}
      {risk && (
        <section className="surface rounded-2xl p-6">
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div>
              <h2 className="text-sm font-bold text-fg">{t("securityPage.riskTitle")}</h2>
              <p className="mt-0.5 text-xs text-fg-subtle">{t("securityPage.riskHint")}</p>
            </div>
            <span className={`badge ${RISK_BADGE[risk.currentRiskLevel] ?? "badge-neutral"}`}>
              {label(t, "activity.level", risk.currentRiskLevel)} · {risk.currentRiskScore}/100
            </span>
          </div>

          <div className="mt-5 grid grid-cols-2 gap-3 sm:grid-cols-4">
            <Stat label={t("securityPage.score")} value={`${overview?.score ?? "—"}/100`} />
            <Stat
              label={t("securityPage.trustedDevices")}
              value={risk.trustedDeviceCount}
              tone={risk.unrecognizedOrRevokedDeviceCount > 0 ? "warn" : undefined}
            />
            <Stat
              label={t("securityPage.failed24h")}
              value={risk.recentFailedLogins24h}
              tone={risk.recentFailedLogins24h > 0 ? "warn" : undefined}
            />
            <Stat
              label={t("securityPage.alerts")}
              value={risk.recentHighRiskEvents}
              tone={risk.recentHighRiskEvents > 0 ? "danger" : undefined}
            />
          </div>

          {risk.factors && risk.factors.length > 0 ? (
            <ul className="mt-5 divide-y divide-line rounded-xl border border-line">
              {risk.factors.map((f, idx) => (
                <li key={`${f.code}-${idx}`} className="flex items-center justify-between gap-3 px-4 py-3">
                  <div>
                    <p className="text-sm font-medium text-fg">{label(t, "securityPage.factor", f.code)}</p>
                    {f.description && <p className="text-xs text-fg-subtle">{f.description}</p>}
                  </div>
                  <span className="font-mono text-xs text-fg-muted">+{f.weight}</span>
                </li>
              ))}
            </ul>
          ) : (
            <p className="mt-5 text-xs text-fg-subtle">{t("securityPage.noFactors")}</p>
          )}

          {risk.recommendations && risk.recommendations.length > 0 && (
            <ul className="mt-4 space-y-1.5">
              {risk.recommendations.map((rec, idx) => (
                <li key={idx} className="flex items-start gap-2 text-xs text-fg-muted">
                  <AlertTriangle className="mt-0.5 h-3.5 w-3.5 shrink-0 text-amber-300" />
                  <span>{rec}</span>
                </li>
              ))}
            </ul>
          )}
        </section>
      )}

      {/* Passkeys */}
      <Card
        icon={Fingerprint}
        title={t("securityPage.passkeys")}
        subtitle={t("securityPage.passkeysHint")}
        action={
          <Link href="/setup/passkey" className="btn btn-primary btn-sm">
            <Plus className="h-3.5 w-3.5" />
            {t("securityPage.addPasskey")}
          </Link>
        }
      >
        {passkeys.length === 0 ? (
          <p className="text-sm text-fg-subtle">{t("securityPage.noPasskeys")}</p>
        ) : (
          <ul className="-my-3 divide-y divide-line">
            {passkeys.map((p) => (
              <li key={p.id} className="flex items-center justify-between py-3">
                <div>
                  <p className="text-sm font-semibold text-fg">{p.deviceLabel}</p>
                  <p className="text-xs text-fg-subtle">
                    {t("securityPage.added")} {formatDate(p.createdAt, locale)}
                  </p>
                </div>
                <button
                  onClick={() => handleRevokePasskey(p.id)}
                  className="btn btn-ghost btn-sm hover:text-red-300"
                  aria-label={t("securityPage.revokePasskey")}
                  title={t("securityPage.revokePasskey")}
                >
                  <Trash2 className="h-4 w-4" />
                </button>
              </li>
            ))}
          </ul>
        )}
      </Card>

      {/* Face */}
      <Card
        icon={ScanFace}
        title={t("face.title")}
        subtitle={
          face?.enrolled
            ? `${t("face.setup.active")} · ${face.engineMode === "FACE_SERVICE_3D" ? t("face.scanner.depthCheck") : t("face.scanner.legacyCheck")}`
            : t("face.setup.notSetUp")
        }
        action={
          face?.enrolled ? (
            <>
              <Link href="/setup/face" className="btn btn-secondary btn-sm">
                {t("face.setup.reenrollTitle")}
              </Link>
              <button onClick={handleDeleteFace} className="btn btn-danger btn-sm">
                <Trash2 className="h-3.5 w-3.5" />
                {t("face.deleteProfile")}
              </button>
            </>
          ) : (
            <Link href="/setup/face" className="btn btn-secondary btn-sm">
              {t("face.setup.enrollTitle")}
            </Link>
          )
        }
      />

      {/* Recovery */}
      <Card
        icon={KeyRound}
        title={t("securityPage.recovery")}
        subtitle={t("securityPage.recoveryHint")}
        action={
          <>
            <button onClick={handleReplacePasskey} disabled={busy} className="btn btn-secondary btn-sm">
              {t("securityPage.replacePasskey")}
            </button>
            <button onClick={handleGenerateBackupCodes} disabled={busy} className="btn btn-primary btn-sm">
              {codes > 0 ? t("securityPage.rotateCodes") : t("securityPage.generateCodes")}
            </button>
          </>
        }
      >
        <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
          <Stat label={t("securityPage.unusedCodes")} value={codes} tone={codes === 0 ? "warn" : undefined} />
          <Stat
            label={t("securityPage.passwordFallback")}
            value={<span className="text-sm">{passwordFallbackOff ? t("securityPage.off") : t("securityPage.on")}</span>}
          />
          <div className="rounded-xl border border-line bg-surface-sunken p-3.5">
            <p className="text-xs text-fg-subtle">{t("securityPage.recoveryPage")}</p>
            <Link href="/recover" className="mt-1 inline-block text-sm font-semibold text-brand-400 hover:text-brand-300">
              {t("securityPage.openRecovery")} →
            </Link>
          </div>
        </div>

        {batch?.codes && (
          <div className="mt-5 rounded-xl border border-amber-500/30 bg-amber-500/[0.06] p-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="flex items-center gap-2 text-xs font-semibold text-amber-200">
                <ShieldAlert className="h-4 w-4 shrink-0" />
                {t("securityPage.saveCodes")}
              </p>
              <button
                onClick={async () => {
                  await navigator.clipboard.writeText(batch.codes.join("\n")).catch(() => undefined);
                  setCopied(true);
                }}
                className="btn btn-secondary btn-sm"
              >
                <Copy className="h-3.5 w-3.5" />
                {copied ? t("common.copied") : t("common.copyAll")}
              </button>
            </div>
            <div className="mt-3 grid grid-cols-2 gap-2 sm:grid-cols-5">
              {batch.codes.map((code: string) => (
                <code
                  key={code}
                  className="select-all rounded-lg border border-line-strong bg-surface-sunken px-2.5 py-1.5 text-center font-mono text-xs text-fg"
                >
                  {code}
                </code>
              ))}
            </div>
          </div>
        )}
      </Card>
    </div>
  );
}
