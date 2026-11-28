"use client";

import React, { useState } from "react";
import Link from "next/link";
import { useRouter } from "next/navigation";
import {
  KeyRound,
  Fingerprint,
  Lock,
  Mail,
  ShieldAlert,
  ShieldCheck,
  CheckCircle2,
  AlertCircle,
  RefreshCw,
  ArrowLeft,
} from "lucide-react";
import { api, getStableDeviceFingerprint } from "@/lib/api";
import { performPasskeyRegistration, isPasskeySupported } from "@/lib/webauthn";

export default function RecoverAccountPage() {
  const router = useRouter();

  const [email, setEmail] = useState("");
  const [backupCode, setBackupCode] = useState("");
  const [untrustOldDevices, setUntrustOldDevices] = useState(true);

  const [ceremony, setCeremony] = useState<any>(null);
  const [deviceLabel, setDeviceLabel] = useState("Replacement Passkey");
  const [revokeOtherPasskeys, setRevokeOtherPasskeys] = useState(true);
  const [newPassword, setNewPassword] = useState("");

  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const handleInitiate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccessMsg(null);
    setLoading(true);
    try {
      const resp = await api.recovery.initiate({
        email: email.trim(),
        backupCode: backupCode.trim(),
        deviceFingerprint: getStableDeviceFingerprint(),
        deviceName: "Recovery Browser",
        untrustExistingDevices: untrustOldDevices,
        reason: "Emergency backup code account recovery",
      });
      setCeremony(resp);
      setSuccessMsg(resp.message);
    } catch (err: any) {
      setError(err.message || "Recovery verification failed.");
    } finally {
      setLoading(false);
    }
  };

  const handleCompletePasskey = async () => {
    if (!ceremony?.ceremonyToken || !ceremony?.passkeyRegistrationOptions) {
      setError("Passkey registration options are unavailable for this ceremony.");
      return;
    }
    const supported = await isPasskeySupported();
    if (!supported) {
      setError("WebAuthn Passkeys are not supported on this device/browser.");
      return;
    }
    setError(null);
    setSuccessMsg(null);
    setLoading(true);
    try {
      const attestation = await performPasskeyRegistration(ceremony.passkeyRegistrationOptions);
      const completed = await api.recovery.completePasskey({
        ceremonyToken: ceremony.ceremonyToken,
        passkeyRegistration: attestation,
        revokeOtherPasskeys,
        deviceFingerprint: getStableDeviceFingerprint(),
        deviceName: deviceLabel.trim() || "Replacement Passkey",
      });
      setSuccessMsg(completed.message || "Passkey recovery completed! Redirecting...");
      setTimeout(() => router.push("/dashboard/security"), 1000);
    } catch (err: any) {
      setError(err.message || "Failed to complete replacement Passkey enrollment.");
    } finally {
      setLoading(false);
    }
  };

  const handleCompletePassword = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!ceremony?.ceremonyToken) return;
    setError(null);
    setSuccessMsg(null);
    setLoading(true);
    try {
      const completed = await api.recovery.completePassword({
        ceremonyToken: ceremony.ceremonyToken,
        newPassword,
        deviceFingerprint: getStableDeviceFingerprint(),
      });
      setSuccessMsg(completed.message || "Password updated. Redirecting to sign in...");
      setTimeout(() => router.push("/login"), 1200);
    } catch (err: any) {
      setError(err.message || "Password recovery blocked by project security policy.");
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="flex-1 flex items-center justify-center px-4 py-12 sm:px-6 lg:px-8 relative">
      <div className="absolute top-1/4 left-1/2 -translate-x-1/2 w-80 h-80 bg-amber-600/10 rounded-full blur-[100px] pointer-events-none" />

      <div className="w-full max-w-lg space-y-6">
        <div className="text-center">
          <div className="inline-flex w-12 h-12 rounded-2xl bg-gradient-to-tr from-amber-500 to-rose-600 items-center justify-center text-white shadow-lg shadow-amber-600/30 mb-3">
            <KeyRound className="w-6 h-6" />
          </div>
          <h2 className="text-2xl sm:text-3xl font-extrabold text-white tracking-tight">
            UMD Account Recovery
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 mt-1">
            Emergency cryptographic backup code verification &amp; Passkey device replacement
          </p>
        </div>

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

        {!ceremony ? (
          <form onSubmit={handleInitiate} className="glass-panel-glow p-6 sm:p-8 rounded-2xl space-y-5">
            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">Account Email</label>
              <div className="relative">
                <Mail className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="name@example.com"
                  className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-navy-900/90 border border-slate-700/80 focus:border-amber-500 text-sm text-white placeholder-slate-500 outline-none"
                />
              </div>
            </div>

            <div>
              <label className="block text-xs font-semibold text-slate-300 mb-1.5">
                Single-Use Emergency Backup Code
              </label>
              <div className="relative">
                <KeyRound className="absolute left-3.5 top-1/2 -translate-y-1/2 w-4 h-4 text-slate-500" />
                <input
                  type="text"
                  required
                  value={backupCode}
                  onChange={(e) => setBackupCode(e.target.value)}
                  placeholder="XXXX-XXXX-XXXX"
                  className="w-full pl-10 pr-4 py-2.5 rounded-xl bg-navy-900/90 border border-slate-700/80 focus:border-amber-500 text-sm font-mono uppercase text-white placeholder-slate-500 outline-none"
                />
              </div>
            </div>

            <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
              <input
                type="checkbox"
                checked={untrustOldDevices}
                onChange={(e) => setUntrustOldDevices(e.target.checked)}
                className="mt-0.5 rounded border-slate-600 bg-navy-900 text-amber-500"
              />
              <span>
                Immediately untrust all previously recognized devices and invalidate every active session
              </span>
            </label>

            <button
              type="submit"
              disabled={loading}
              className="w-full py-3 px-4 rounded-xl font-semibold bg-gradient-to-r from-amber-600 to-rose-600 hover:from-amber-500 hover:to-rose-500 text-white text-sm shadow-lg transition-all flex items-center justify-center gap-2 disabled:opacity-50"
            >
              {loading && <RefreshCw className="w-4 h-4 animate-spin" />}
              <span>Verify Backup Code &amp; Revoke Sessions</span>
            </button>
          </form>
        ) : (
          <div className="glass-panel-glow p-6 sm:p-8 rounded-2xl space-y-6">
            <div className="p-3.5 rounded-xl bg-navy-900 border border-slate-700/80 space-y-1 text-xs">
              <div className="flex items-center justify-between">
                <span className="text-slate-400 font-mono">POLICY MODE</span>
                <span className="px-2 py-0.5 rounded bg-slate-800 text-amber-300 font-mono font-bold">
                  {ceremony.policyMode}
                </span>
              </div>
              <div className="flex items-center justify-between">
                <span className="text-slate-400 font-mono">SESSIONS INVALIDATED</span>
                <span className="text-emerald-400 font-mono font-bold">
                  {ceremony.invalidatedSessionsCount} revoked across all devices
                </span>
              </div>
            </div>

            {/* Passkey Device Replacement */}
            {ceremony.passkeyRegistrationOptions && (
              <div className="space-y-3 p-4 rounded-xl bg-blue-500/10 border border-blue-500/30">
                <div className="flex items-center gap-2 text-sm font-bold text-white">
                  <Fingerprint className="w-4 h-4 text-blue-400" />
                  <span>Enroll Replacement Passkey</span>
                </div>
                <input
                  type="text"
                  value={deviceLabel}
                  onChange={(e) => setDeviceLabel(e.target.value)}
                  placeholder="Replacement Device Label"
                  className="w-full px-3 py-2 rounded-xl bg-navy-950 border border-slate-700 text-xs text-white outline-none"
                />
                <label className="flex items-center gap-2 text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={revokeOtherPasskeys}
                    onChange={(e) => setRevokeOtherPasskeys(e.target.checked)}
                    className="rounded border-slate-600 bg-navy-900"
                  />
                  <span>Revoke lost or old passkey credentials upon completion</span>
                </label>
                <button
                  type="button"
                  onClick={handleCompletePasskey}
                  disabled={loading}
                  className="w-full py-2.5 px-4 rounded-xl font-semibold bg-blue-600 hover:bg-blue-500 text-white text-xs flex items-center justify-center gap-2 disabled:opacity-50"
                >
                  <ShieldCheck className="w-4 h-4" />
                  <span>Enroll Passkey &amp; Complete Recovery</span>
                </button>
              </div>
            )}

            {/* Password Fallback (only if permitted by project policy) */}
            {ceremony.passwordResetPermitted ? (
              <form onSubmit={handleCompletePassword} className="space-y-3 p-4 rounded-xl bg-slate-900/70 border border-slate-700">
                <div className="flex items-center gap-2 text-sm font-bold text-white">
                  <Lock className="w-4 h-4 text-slate-300" />
                  <span>Or Reset Account Password</span>
                </div>
                <input
                  type="password"
                  minLength={8}
                  required
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  placeholder="New strong password (min 8 chars)"
                  className="w-full px-3 py-2 rounded-xl bg-navy-950 border border-slate-700 text-xs text-white outline-none"
                />
                <button
                  type="submit"
                  disabled={loading}
                  className="w-full py-2.5 px-4 rounded-xl font-semibold bg-slate-800 hover:bg-slate-700 text-white text-xs border border-slate-600"
                >
                  Update Password &amp; Sign In Fresh
                </button>
              </form>
            ) : (
              <div className="p-3.5 rounded-xl bg-rose-500/10 border border-rose-500/30 text-xs text-rose-300 flex items-start gap-2">
                <ShieldAlert className="w-4 h-4 shrink-0 mt-0.5 text-rose-400" />
                <span>
                  Password reset fallback is disabled under mandatory <strong>{ceremony.policyMode}</strong> policy.
                  Passkey re-enrollment is required to restore access.
                </span>
              </div>
            )}
          </div>
        )}

        <div className="text-center">
          <Link href="/login" className="inline-flex items-center gap-1.5 text-xs text-slate-400 hover:text-white">
            <ArrowLeft className="w-3.5 h-3.5" />
            <span>Back to Login</span>
          </Link>
        </div>
      </div>
    </div>
  );
}
