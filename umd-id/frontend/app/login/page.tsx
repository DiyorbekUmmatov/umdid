"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import { Fingerprint, ScanFace, Lock, Mail, ArrowRight, AlertCircle, CheckCircle2, ShieldCheck, RefreshCw } from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { api, getStableDeviceFingerprint } from "@/lib/api";
import { performPasskeyLogin, isPasskeySupported } from "@/lib/webauthn";
import { FaceCameraScanner } from "@/components/FaceCameraScanner";
import type { ActiveGesturePayloadDto } from "@/lib/faceRecognition";

export default function LoginPage() {
  const { t } = useTranslation();
  const router = useRouter();

  const [identifier, setIdentifier] = useState("");
  const [password, setPassword] = useState("");
  const [showPasswordForm, setShowPasswordForm] = useState(false);
  const [showFaceModal, setShowFaceModal] = useState(false);
  const [faceChallenge, setFaceChallenge] = useState<string | null>(null);
  const [faceGestures, setFaceGestures] = useState<string[]>(["BLINK", "TURN_LEFT"]);

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  // 1. Password Login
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
      setSuccessMsg("Authentication successful! Redirecting to dashboard...");
      setTimeout(() => router.push("/dashboard"), 800);
    } catch (err: any) {
      setError(err.message || "Invalid credentials. Please check your details.");
    } finally {
      setLoading(false);
    }
  };

  // 2. Passkey / WebAuthn Login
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

      setSuccessMsg("Passkey verified! Welcome to UMD ID.");
      setTimeout(() => router.push("/dashboard"), 800);
    } catch (err: any) {
      console.error(err);
      setError(err.message || "Passkey verification failed or cancelled.");
    } finally {
      setLoading(false);
    }
  };

  // 3. Face Recognition Start
  const handleOpenFaceLogin = async () => {
    if (!identifier || !identifier.includes("@")) {
      setError("Please enter your account email address first to initiate face recognition.");
      return;
    }
    setError(null);
    setLoading(true);

    try {
      const resp = await api.face.startVerification(identifier);
      setFaceChallenge(resp.challenge);
      if (Array.isArray(resp.requiredGestures) && resp.requiredGestures.length > 0) {
        setFaceGestures(resp.requiredGestures);
      }
      setShowFaceModal(true);
    } catch (err: any) {
      setError(err.message || "Could not initialize face verification for this email.");
    } finally {
      setLoading(false);
    }
  };

  // 4. Face Recognition Complete
  const handleFaceCaptured = async (data: {
    templateVector: number[];
    livenessPassed: boolean;
    qualityScore: number;
    activeGesturePayload?: ActiveGesturePayloadDto;
  }) => {
    if (!faceChallenge || !identifier) return;
    setLoading(true);
    setError(null);

    try {
      await api.face.completeVerification({
        challenge: faceChallenge,
        email: identifier,
        templateVector: data.templateVector,
        livenessPassed: data.livenessPassed,
        deviceFingerprint: getStableDeviceFingerprint(),
        activeGesturePayload: data.activeGesturePayload,
      });

      setShowFaceModal(false);
      setSuccessMsg("Biometric face match confirmed! Redirecting...");
      setTimeout(() => router.push("/dashboard"), 800);
    } catch (err: any) {
      setError(err.message || "Face recognition failed. Features did not match enrolled profile.");
      setShowFaceModal(false);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex-1 flex items-center justify-center px-4 py-12 sm:px-6 lg:px-8 relative">
      {/* Background ambient lighting */}
      <div className="absolute top-1/4 left-1/2 -translate-x-1/2 w-80 h-80 bg-blue-600/10 rounded-full blur-[100px] pointer-events-none" />

      <div className="w-full max-w-md space-y-6">
        {/* Header */}
        <div className="text-center">
          <div className="inline-flex w-12 h-12 rounded-2xl bg-gradient-to-tr from-blue-600 to-purple-600 items-center justify-center text-white shadow-lg shadow-blue-600/30 mb-3">
            <ShieldCheck className="w-6 h-6" />
          </div>
          <h2 className="text-2xl sm:text-3xl font-extrabold text-white tracking-tight">
            {t("auth.loginTitle")}
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 mt-1">
            {t("auth.loginSubtitle")}
          </p>
        </div>

        {/* Status Alerts */}
        {error && (
          <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-500/30 flex items-start gap-2.5 text-xs text-red-300">
            <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
            <span>{error}</span>
          </div>
        )}
        {successMsg && (
          <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-start gap-2.5 text-xs text-emerald-300">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <span>{successMsg}</span>
          </div>
        )}

        {/* Login Box */}
        <div className="glass-panel-glow p-6 sm:p-8 rounded-2xl space-y-5">
          {/* Email / Identifier input */}
          <div>
            <label className="block text-xs font-semibold text-slate-300 mb-1.5">
              {t("auth.emailOrPhone")}
            </label>
            <div className="relative">
              <Mail className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
              <input
                type="text"
                value={identifier}
                onChange={(e) => setIdentifier(e.target.value)}
                placeholder="name@example.com"
                className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-navy-900/90 border border-slate-700/80 focus:border-blue-500 focus:ring-1 focus:ring-blue-500 text-sm text-white placeholder-slate-500 transition-all outline-none"
              />
            </div>
          </div>

          {/* Primary Biometric Actions */}
          <div className="space-y-3 pt-1">
            {/* 1-Click Passkey button */}
            <button
              type="button"
              onClick={handlePasskeyLogin}
              disabled={loading}
              className="w-full py-3 px-4 rounded-xl font-semibold bg-gradient-to-r from-blue-600 via-indigo-600 to-blue-700 hover:from-blue-500 hover:to-indigo-500 text-white text-sm shadow-lg shadow-blue-600/30 transition-all flex items-center justify-center gap-2 group disabled:opacity-50"
            >
              <Fingerprint className="w-4 h-4 text-blue-200 group-hover:scale-110 transition-transform" />
              <span>{t("auth.loginWithPasskey")}</span>
            </button>

            {/* Face Recognition button */}
            <button
              type="button"
              onClick={handleOpenFaceLogin}
              disabled={loading}
              className="w-full py-3 px-4 rounded-xl font-semibold bg-gradient-to-r from-purple-700 via-indigo-700 to-purple-800 hover:from-purple-600 hover:to-indigo-600 text-white text-sm shadow-lg shadow-purple-600/25 transition-all flex items-center justify-center gap-2 group disabled:opacity-50"
            >
              <ScanFace className="w-4 h-4 text-purple-200 group-hover:scale-110 transition-transform" />
              <span>{t("auth.loginWithFace")}</span>
            </button>
          </div>

          {/* Divider */}
          <div className="relative flex py-1 items-center">
            <div className="flex-grow border-t border-slate-800" />
            <span className="flex-shrink mx-4 text-slate-500 text-xs uppercase font-medium">
              {t("auth.or")}
            </span>
            <div className="flex-grow border-t border-slate-800" />
          </div>

          {/* Password Fallback Toggle */}
          {!showPasswordForm ? (
            <button
              type="button"
              onClick={() => setShowPasswordForm(true)}
              className="w-full py-2.5 px-4 rounded-xl bg-slate-800/60 hover:bg-slate-800 border border-slate-700/80 text-xs font-semibold text-slate-300 hover:text-white transition-all flex items-center justify-center gap-2"
            >
              <Lock className="w-3.5 h-3.5 text-slate-400" />
              <span>{t("auth.loginWithPassword")}</span>
            </button>
          ) : (
            <form onSubmit={handlePasswordLogin} className="space-y-4">
              <div>
                <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                  {t("auth.password")}
                </label>
                <div className="relative">
                  <Lock className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                  <input
                    type="password"
                    value={password}
                    onChange={(e) => setPassword(e.target.value)}
                    placeholder="••••••••"
                    required
                    className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-navy-900/90 border border-slate-700/80 focus:border-blue-500 focus:ring-1 focus:ring-blue-500 text-sm text-white placeholder-slate-500 transition-all outline-none"
                  />
                </div>
              </div>

              <button
                type="submit"
                disabled={loading}
                className="w-full py-2.5 px-4 rounded-xl font-semibold bg-blue-600 hover:bg-blue-500 text-white text-xs shadow-md transition-all flex items-center justify-center gap-2"
              >
                {loading && <RefreshCw className="w-3.5 h-3.5 animate-spin" />}
                <span>{t("auth.submit")}</span>
              </button>
            </form>
          )}

          {/* Register & Recovery Links */}
          <div className="text-center pt-2 space-y-1.5">
            <div>
              <span className="text-xs text-slate-400">
                {t("auth.dontHaveAccount")}{" "}
              </span>
              <Link
                href="/register"
                className="text-xs font-semibold text-blue-400 hover:text-blue-300 transition-colors"
              >
                {t("nav.register")}
              </Link>
            </div>
            <div>
              <Link
                href="/recover"
                className="text-xs font-semibold text-amber-400 hover:text-amber-300 transition-colors"
              >
                Lost your device? Recover with backup code →
              </Link>
            </div>
          </div>
        </div>
      </div>

      {/* Face Authentication Modal */}
      {showFaceModal && (
        <div className="fixed inset-0 z-50 bg-navy-900/90 backdrop-blur-md flex items-center justify-center p-4">
          <div className="glass-panel-glow p-6 rounded-3xl max-w-md w-full relative flex flex-col items-center">
            <h3 className="text-lg font-bold text-white mb-1 flex items-center gap-2">
              <ScanFace className="w-5 h-5 text-purple-400" />
              <span>Face Verification Login</span>
            </h3>
            <p className="text-xs text-slate-400 text-center mb-4">
              Position face in frame for account: <span className="text-blue-400 font-mono">{identifier}</span>
            </p>

            <FaceCameraScanner
              mode="verify"
              requiredGestures={faceGestures}
              onCapture={handleFaceCaptured}
              isLoading={loading}
            />

            <button
              onClick={() => setShowFaceModal(false)}
              className="mt-4 px-4 py-1.5 rounded-xl text-xs text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
            >
              Cancel Camera Verification
            </button>
          </div>
        </div>
      )}
    </div>
  );
}
