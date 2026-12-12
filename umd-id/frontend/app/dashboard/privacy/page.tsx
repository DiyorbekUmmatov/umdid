"use client";

import React, { useEffect, useState } from "react";
import { AlertCircle, CheckCircle2 } from "lucide-react";
import { api } from "@/lib/api";
import { useTranslation } from "@/lib/i18n";
import { PageHeader } from "@/components/PageHeader";
import { formatDate, label } from "@/lib/format";

export default function PrivacyPage() {
  const { t, locale } = useTranslation();
  const [consents, setConsents] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    loadConsents();
  }, []);

  const loadConsents = async () => {
    setLoading(true);
    try {
      setConsents(await api.consent.list());
    } catch {
      setConsents([]);
    } finally {
      setLoading(false);
    }
  };

  const act = async (question: string, action: () => Promise<unknown>, done?: string) => {
    if (!confirm(question)) return false;
    setMsg(null);
    setError(null);
    try {
      await action();
      if (done) setMsg(done);
      return true;
    } catch (err: any) {
      setError(err?.message || t("common.error"));
      return false;
    }
  };

  const handleDeleteAccount = async () => {
    const ok = await act(t("privacy.deleteAccountConfirm"), async () => {
      await api.users.deleteMe();
      await api.auth.logout().catch(() => undefined);
    });
    if (ok) window.location.href = "/register";
  };

  return (
    <div className="max-w-4xl space-y-6">
      <PageHeader title={t("privacy.title")} subtitle={t("privacy.subtitle")} />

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

      <section className="surface rounded-2xl">
        <div className="border-b border-line px-6 py-4">
          <h2 className="text-sm font-bold text-fg">{t("privacy.consents")}</h2>
          <p className="mt-1 text-xs text-fg-subtle">{t("privacy.consentsHint")}</p>
        </div>
        {consents.length === 0 ? (
          <p className="px-6 py-5 text-sm text-fg-subtle">{loading ? t("common.loading") : t("privacy.noConsents")}</p>
        ) : (
          <ul className="divide-y divide-line">
            {consents.map((c) => (
              <li key={c.id} className="flex items-center justify-between gap-4 px-6 py-4">
                <div>
                  <p className="text-sm font-semibold text-fg">{label(t, "privacy.consentType", c.consentType)}</p>
                  <p className="mt-0.5 text-xs text-fg-subtle">
                    {t("privacy.policy")} {c.policyVersion} · {t("privacy.granted")} {formatDate(c.createdAt, locale)}
                  </p>
                </div>
                <button
                  onClick={async () => {
                    if (await act(t("privacy.revokeConfirm"), () => api.consent.revoke(c.id), t("privacy.revoked"))) loadConsents();
                  }}
                  className="btn btn-secondary btn-sm"
                >
                  {t("privacy.revoke")}
                </button>
              </li>
            ))}
          </ul>
        )}
      </section>

      <section className="rounded-2xl border border-red-500/25">
        <h2 className="border-b border-red-500/20 px-6 py-4 text-sm font-bold text-red-300">{t("privacy.dangerZone")}</h2>
        <ul className="divide-y divide-line">
          <li className="flex flex-col justify-between gap-3 px-6 py-4 sm:flex-row sm:items-center">
            <div>
              <p className="text-sm font-semibold text-fg">{t("privacy.eraseFace")}</p>
              <p className="mt-0.5 text-xs text-fg-subtle">{t("privacy.eraseFaceHint")}</p>
            </div>
            <button
              onClick={() => act(t("privacy.eraseFaceConfirm"), () => api.face.deleteProfile(), t("privacy.faceErased"))}
              className="btn btn-danger btn-sm shrink-0"
            >
              {t("privacy.eraseFaceAction")}
            </button>
          </li>
          <li className="flex flex-col justify-between gap-3 px-6 py-4 sm:flex-row sm:items-center">
            <div>
              <p className="text-sm font-semibold text-fg">{t("privacy.deleteAccount")}</p>
              <p className="mt-0.5 text-xs text-fg-subtle">{t("privacy.deleteAccountHint")}</p>
            </div>
            <button onClick={handleDeleteAccount} className="btn btn-sm shrink-0 bg-red-600 text-white hover:bg-red-500">
              {t("privacy.deleteAccountAction")}
            </button>
          </li>
        </ul>
      </section>
    </div>
  );
}
