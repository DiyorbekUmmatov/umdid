"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Fingerprint, ScanFace, Lock, Mail, AlertCircle, CheckCircle2, Loader2, X } from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { api, getStableDeviceFingerprint } from "@/lib/api";
import { performPasskeyLogin } from "@/lib/webauthn";
import { FaceCameraScanner, describeFaceError, type FaceCapture } from "@/components/FaceCameraScanner";
import { LogoMark } from "@/components/Logo";

export default function LoginPage() {
  const { t } = useTranslation();
  const router = useRouter();

  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [showPasswordForm, setShowPasswordForm] = useState(false);
  const [showFaceModal, setShowFaceModal] = useState(false);
  const [faceChallenge, setFaceChallenge] = useState<string | null>(null);
  const [faceGestures, setFaceGestures] = useState<string[]>(["BLINK", "TURN_LEFT"]);
  const [poseChallengeId, setPoseChallengeId] = useState<string | null>(null);
  const [poseSteps, setPoseSteps] = useState<string[] | undefined>(undefined);
  const [faceAttempt, setFaceAttempt] = useState(0);
  // "identify": no email entered, the account is found from the face (1:N).
  const [faceMode, setFaceMode] = useState<"verify" | "identify">("verify");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const goToDashboard = (message: string) => {
    setSuccessMsg(message);
    setTimeout(() => router.push("/dashboard"), 600);
  };

  // 1. Password
  const handlePasswordLogin = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setLoading(true);
    try {
      await api.auth.login({
        identifier,
        password,
        deviceName: "Web Browser",
        deviceFingerprint: getStableDeviceFingerprint(),
      });
      goToDashboard("Signed in. Redirecting…");
    } catch (err: any) {
      setError(err.message || "Incorrect email or password.");
    } finally {
      setLoading(false);
    }
  };

  // 2. Passkey / WebAuthn
  const handlePasskeyLogin = async () => {
    setError(null);
    setLoading(true);
    try {
      const options = await api.passkeys.getLoginOptions(identifier || undefined);
      const assertion = await performPasskeyLogin(options);
      await api.passkeys.verifyLogin({
        ...assertion,
        email: identifier || undefined,
        deviceFingerprint: getStableDeviceFingerprint(),
      });
      goToDashboard("Passkey verified. Redirecting…");
    } catch (err: any) {
      console.error(err);
      setError(err.message || "Passkey sign-in was cancelled or failed.");
    } finally {
      setLoading(false);
    }
  };

  // 3. Face sign-in — start. With an email: 1:1 check against that account.
  // Without one: the face service searches all enrolled faces of the project.
  const handleOpenFaceLogin = async () => {
    const email = identifier.trim();
    if (email && !email.includes("@")) {
      setError(t("auth.emailFirst"));
      return;
    }
    setError(null);
    setLoading(true);
    try {
      if (!email) {
        const resp = await api.face.startIdentification();
        setFaceMode("identify");
        setFaceChallenge(null);
        setPoseChallengeId(resp.poseChallengeId);
        setPoseSteps(resp.poseSteps);
        setFaceAttempt((n) => n + 1);
        setShowFaceModal(true);
        return;
      }
      setFaceMode("verify");
      const resp = await api.face.startVerification(email);
      setFaceChallenge(resp.challenge);
      if (Array.isArray(resp.requiredGestures) && resp.requiredGestures.length > 0) {
        setFaceGestures(resp.requiredGestures);
      }
      setPoseChallengeId(resp.poseChallengeId ?? null);
      setPoseSteps(Array.isArray(resp.poseSteps) && resp.poseSteps.length > 0 ? resp.poseSteps : undefined);
      setFaceAttempt((n) => n + 1);
      setShowFaceModal(true);
    } catch (err: any) {
      setError(describeFaceError(err, t) || "Face verification is not available for this account.");
    } finally {
      setLoading(false);
    }
  };

  // 4. Face verification — complete
  const handleFaceCaptured = async (data: FaceCapture) => {
    if (faceMode === "identify") {
      if (data.kind !== "frames" || !poseChallengeId) return;
      setLoading(true);
      setError(null);
      try {
        await api.face.completeIdentification({
          poseChallengeId,
          frames: data.frames,
          deviceFingerprint: getStableDeviceFingerprint(),
        });
        setShowFaceModal(false);
        goToDashboard(t("auth.faceVerified"));
      } catch (err: any) {
        setError(describeFaceError(err, t, poseSteps));
        setShowFaceModal(false);
      } finally {
        setLoading(false);
      }
      return;
    }
    if (!faceChallenge || !identifier) return;
    setLoading(true);
    setError(null);
    try {
      await api.face.completeVerification(
        data.kind === "frames"
          ? {
              challenge: faceChallenge,
              email: identifier,
              deviceFingerprint: getStableDeviceFingerprint(),
              poseChallengeId: poseChallengeId ?? undefined,
              frames: data.frames,
            }
          : {
              challenge: faceChallenge,
              email: identifier,
              deviceFingerprint: getStableDeviceFingerprint(),
              templateVector: data.templateVector,
              livenessPassed: data.livenessPassed,
              activeGesturePayload: data.activeGesturePayload,
            }
      );
      setShowFaceModal(false);
      goToDashboard(t("auth.faceVerified"));
    } catch (err: any) {
      setError(describeFaceError(err, t, poseSteps));
      setShowFaceModal(false);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex flex-1 items-center justify-center px-4 py-16">
      <div className="w-full max-w-[400px]">
        <div className="mb-8 text-center">
          <LogoMark className="mx-auto h-9 w-9 text-fg" />
          <h1 className="mt-6 text-2xl font-bold text-fg">{t("auth.loginTitle")}</h1>
          <p className="mt-2 text-sm text-fg-muted">{t("auth.loginSubtitle")}</p>
        </div>

        {(error || successMsg) && (
          <div className={`alert mb-4 ${error ? "alert-error" : "alert-success"}`} role="status">
            {error ? (
              <AlertCircle className="mt-0.5 h-4 w-4 shrink-0" />
            ) : (
              <CheckCircle2 className="mt-0.5 h-4 w-4 shrink-0" />
            )}
            <span>{error || successMsg}</span>
          </div>
        )}

        <div className="surface space-y-5 rounded-2xl p-6 sm:p-7">
          <div>
            <label htmlFor="identifier" className="label">
              {t("auth.emailOrPhone")}
            </label>
            <div className="relative">
              <Mail className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-subtle" />
              <input
                id="identifier"
                type="text"
                autoComplete="username webauthn"
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder="name@company.uz"
                className="field field-icon"
              />
            </div>
          </div>

          <div className="space-y-2.5">
            <button type="button" onClick={handlePasskeyLogin} disabled={loading} className="btn btn-primary btn-block">
              <Fingerprint className="h-4 w-4" />
              {t("auth.loginWithPasskey")}
            </button>
            <button type="button" onClick={handleOpenFaceLogin} disabled={loading} className="btn btn-secondary btn-block">
              <ScanFace className="h-4 w-4" />
              {t("auth.loginWithFace")}
            </button>
            <p className="text-center text-xs text-fg-subtle">{t("auth.faceNoEmailNote")}</p>
          </div>

          <div className="flex items-center gap-3 text-[11px] uppercase tracking-wider text-fg-subtle">
            <span className="h-px flex-1 bg-line" />
            {t("auth.or")}
            <span className="h-px flex-1 bg-line" />
          </div>

          {!showPasswordForm ? (
            <button type="button" onClick={() => setShowPasswordForm(true)} className="btn btn-ghost btn-block">
              <Lock className="h-4 w-4" />
              {t("auth.loginWithPassword")}
            </button>
          ) : (
            <form onSubmit={handlePasswordLogin} className="space-y-4">
              <div>
                <div className="flex items-center justify-between">
                  <label htmlFor="password" className="label">
                    {t("auth.password")}
                  </label>
                </div>
                <div className="relative">
                  <Lock className="pointer-events-none absolute left-3 top-1/2 h-4 w-4 -translate-y-1/2 text-fg-subtle" />
                  <input
                    id="password"
                    type="password"
                    autoComplete="current-password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    required
                    autoFocus
                    className="field field-icon"
                  />
                </div>
              </div>
              <button type="submit" disabled={loading} className="btn btn-secondary btn-block">
                {loading && <Loader2 className="h-4 w-4 animate-spin" />}
                {t("auth.submit")}
              </button>
            </form>
          )}
        </div>

        <div className="mt-6 space-y-2 text-center text-sm">
          <p className="text-fg-muted">
            {t("auth.dontHaveAccount")}{" "}
            <Link href="/register" className="font-semibold text-fg underline-offset-4 hover:underline">
              {t("auth.createAccount")}
            </Link>
          </p>
          <p className="text-fg-subtle">
            {t("auth.recover")}{" "}
            <Link href="/recover" className="font-medium text-brand-400 underline-offset-4 hover:underline">
              {t("auth.recoverLink")}
            </Link>
          </p>
        </div>
      </div>

      {showFaceModal && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/70 p-4"
          role="dialog"
          aria-modal="true"
          aria-labelledby="face-modal-title"
        >
          <div className="surface relative flex w-full max-w-md flex-col items-center rounded-2xl p-6 shadow-2xl">
            <button
              type="button"
              onClick={() => setShowFaceModal(false)}
              aria-label={t("auth.cancel")}
              className="absolute right-3 top-3 flex h-8 w-8 items-center justify-center rounded-lg text-fg-subtle hover:bg-surface-raised hover:text-fg"
            >
              <X className="h-4 w-4" />
            </button>
            <h3 id="face-modal-title" className="text-lg font-bold text-fg">
              {t("auth.faceModalTitle")}
            </h3>
            <p className="mb-5 mt-1 text-center text-xs text-fg-muted">
              {faceMode === "identify" ? (
                t("auth.faceModalHintAny")
              ) : (
                <>
                  {t("auth.faceModalHint")} <span className="font-mono text-fg">{identifier}</span>
                </>
              )}
            </p>

            <FaceCameraScanner
              key={faceAttempt}
              mode="verify"
              poseSteps={poseSteps}
              requiredGestures={faceGestures}
              onCapture={handleFaceCaptured}
              isLoading={loading}
            />

            <button type="button" onClick={() => setShowFaceModal(false)} className="btn btn-ghost btn-sm mt-4">
              {t("auth.cancel")}
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
