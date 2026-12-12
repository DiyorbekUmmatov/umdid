"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { AlertCircle, CheckCircle2, Loader2 } from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { api } from "@/lib/api";
import { LogoMark } from "@/components/Logo";

function Field({
  id,
  label,
  children,
}: {
  id: string;
  label: string;
  children: React.ReactNode;
}) {
  return (
    <div>
      <label htmlFor={id} className="label">
        {label}
      </label>
      {children}
    </div>
  );
}

export default function RegisterPage() {
  const { t, locale } = useTranslation();
  const router = useRouter();

  const [firstName, setFirstName] = useState("");
  const [lastName, setLastName] = useState("");
  const [email, setEmail] = useState("");
  const [phoneNumber, setPhoneNumber] = useState("+998");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [consentTerms, setConsentTerms] = useState(false);
  const [consentBiometrics, setConsentBiometrics] = useState(true);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const handleRegister = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);

    if (password !== confirmPassword) {
      setError("Passwords do not match.");
      return;
    }
    if (password.length < 8) {
      setError("Password must be at least 8 characters.");
      return;
    }
    if (!consentTerms) {
      setError("Please accept the Terms of Service and Privacy Policy.");
      return;
    }

    setLoading(true);
    try {
      const resp = await api.auth.register({
        firstName,
        lastName,
        email,
        phoneNumber,
        password,
        confirmPassword,
        consentTerms,
        preferredLanguage: locale,
      });

      setSuccess("Account created.");
      setTimeout(() => {
        router.push(resp.verificationRequired ? `/verify?email=${encodeURIComponent(email)}` : "/login");
      }, 600);
    } catch (err: any) {
      setError(err.message || "Could not create the account. Please check the form.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex flex-1 items-center justify-center px-4 py-16">
      <div className="w-full max-w-[520px]">
        <div className="mb-8 text-center">
          <LogoMark className="mx-auto h-9 w-9 text-fg" />
          <h1 className="mt-6 text-2xl font-bold text-fg">{t("auth.registerTitle")}</h1>
          <p className="mx-auto mt-2 max-w-sm text-sm text-fg-muted">{t("auth.registerSubtitle")}</p>
        </div>

        {(error || success) && (
          <div className={`alert mb-4 ${error ? "alert-error" : "alert-success"}`} role="status">
            {error ? (
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            ) : (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            )}
            <span>{error || success}</span>
          </div>
        )}

        <form onSubmit={handleRegister} className="surface space-y-4 rounded-2xl p-6 sm:p-7">
          <div className="grid gap-4 sm:grid-cols-2">
            <Field id="firstName" label={t("auth.firstName")}>
              <input
                id="firstName"
                type="text"
                required
                autoComplete="given-name"
                value={firstName}
                onChange={(e) => setFirstName(e.target.value)}
                className="field"
              />
            </Field>
            <Field id="lastName" label={t("auth.lastName")}>
              <input
                id="lastName"
                type="text"
                required
                autoComplete="family-name"
                value={lastName}
                onChange={(e) => setLastName(e.target.value)}
                className="field"
              />
            </Field>
          </div>

          <Field id="email" label="Email">
            <input
              id="email"
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="name@company.uz"
              className="field"
            />
          </Field>

          <Field id="phone" label={t("auth.phoneNumber")}>
            <input
              id="phone"
              type="tel"
              required
              autoComplete="tel"
              value={phoneNumber}
              onChange={(e) => setPhoneNumber(e.target.value)}
              placeholder="+998 90 123 45 67"
              className="field tabular-nums"
            />
          </Field>

          <div className="grid gap-4 sm:grid-cols-2">
            <Field id="password" label={t("auth.password")}>
              <input
                id="password"
                type="password"
                required
                minLength={8}
                autoComplete="new-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                className="field"
              />
            </Field>
            <Field id="confirmPassword" label={t("auth.confirmPassword")}>
              <input
                id="confirmPassword"
                type="password"
                required
                autoComplete="new-password"
                value={confirmPassword}
                onChange={(e) => setConfirmPassword(e.target.value)}
                className="field"
              />
            </Field>
          </div>

          <div className="space-y-3 border-t border-line pt-4 text-sm">
            <label className="flex cursor-pointer items-start gap-3 text-fg">
              <input
                type="checkbox"
                required
                checked={consentTerms}
                onChange={(e) => setConsentTerms(e.target.checked)}
                className="mt-0.5 h-4 w-4 shrink-0"
              />
              <span>{t("auth.termsConsent")}</span>
            </label>
            <label className="flex cursor-pointer items-start gap-3 text-fg-muted">
              <input
                type="checkbox"
                checked={consentBiometrics}
                onChange={(e) => setConsentBiometrics(e.target.checked)}
                className="mt-0.5 h-4 w-4 shrink-0"
              />
              <span>{t("auth.biometricConsent")}</span>
            </label>
          </div>

          <button type="submit" disabled={loading} className="btn btn-primary btn-block !mt-6">
            {loading && <Loader2 className="h-4 w-4 animate-spin" />}
            {t("auth.createAccount")}
          </button>
        </form>

        <p className="mt-6 text-center text-sm text-fg-muted">
          {t("auth.alreadyHaveAccount")}{" "}
          <Link href="/login" className="font-semibold text-fg underline-offset-4 hover:underline">
            {t("nav.login")}
          </Link>
        </p>
      </div>
    </div>
  );
}
