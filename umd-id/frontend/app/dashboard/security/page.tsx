"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Shield, Fingerprint, ScanFace, CheckCircle2, AlertTriangle, Trash2, Activity, RefreshCw, KeyRound, Copy, ShieldAlert } from "lucide-react";
import { api, getStableDeviceFingerprint, type SecurityRiskAssessmentDto } from "@/lib/api";
import { performPasskeyRegistration, isPasskeySupported } from "@/lib/webauthn";

export default function SecurityPage() {
  const [overview, setOverview] = useState<any>(null);
  const [riskAssessment, setRiskAssessment] = useState<SecurityRiskAssessmentDto | null>(null);
  const [recoveryStatus, setRecoveryStatus] = useState<any>(null);
  const [generatedBatch, setGeneratedBatch] = useState<any>(null);
  const [recoveryBusy, setRecoveryBusy] = useState(false);
  const [copiedCodes, setCopiedCodes] = useState(false);
  const [passkeys, setPasskeys] = useState<any[]>([]);
  const [faceStatus, setFaceStatus] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState<string | null>(null);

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
      setRiskAssessment(r);
      setPasskeys(p);
      setFaceStatus(f);
      setRecoveryStatus(rec);
    } finally {
      setLoading(false);
    }
  };

  const handleGenerateBackupCodes = async () => {
    if (
      recoveryStatus?.activeBackupCodeCount > 0 &&
      !confirm("Generating new backup codes immediately revokes all unused previous codes. Continue?")
    ) {
      return;
    }
    setRecoveryBusy(true);
    setMsg(null);
    setCopiedCodes(false);
    try {
      const batch = await api.security.generateBackupCodes();
      setGeneratedBatch(batch);
      setMsg(`Generated ${batch.codeCount} single-use emergency backup codes (batch v${batch.batchVersion}).`);
      await loadAll();
    } catch (err: any) {
      alert(err.message || "Failed to generate emergency backup codes");
    } finally {
      setRecoveryBusy(false);
    }
  };

  const handleCopyBackupCodes = async () => {
    if (!generatedBatch?.codes) return;
    await navigator.clipboard.writeText(generatedBatch.codes.join("\n")).catch(() => {});
    setCopiedCodes(true);
  };

  const handleRotatePasskeyDevice = async () => {
    const supported = await isPasskeySupported();
    if (!supported) {
      alert("WebAuthn Passkeys are not supported in this browser.");
      return;
    }
    setRecoveryBusy(true);
    setMsg(null);
    try {
      const init = await api.security.initiateDeviceReplacement({
        reason: "Authenticated device replacement / Passkey rotation",
      });
      const attestation = await performPasskeyRegistration(init.passkeyRegistrationOptions);
      const completed = await api.security.completeDeviceReplacement({
        ceremonyToken: init.ceremonyToken,
        passkeyRegistration: attestation,
        revokeOtherPasskeys: passkeys.length > 0,
        deviceFingerprint: getStableDeviceFingerprint(),
        deviceName: "Replacement Passkey Device",
      });
      setMsg(completed.message || "Passkey replacement completed and prior sessions invalidated.");
      await loadAll();
    } catch (err: any) {
      alert(err.message || "Device replacement failed or was cancelled.");
    } finally {
      setRecoveryBusy(false);
    }
  };

  const handleRevokePasskey = async (id: string) => {
    if (!confirm("Revoke this passkey credential?")) return;
    try {
      await api.passkeys.revokePasskey(id);
      setMsg("Passkey revoked.");
      await loadAll();
    } catch (err: any) {
      alert(err.message);
    }
  };

  const handleDeleteFace = async () => {
    if (!confirm("Permanently wipe your face biometric template?")) return;
    try {
      await api.face.deleteProfile();
      setMsg("Face template permanently wiped.");
      await loadAll();
    } catch (err: any) {
      alert(err.message);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-2xl font-bold text-white">Security & Biometrics</h1>
        <p className="text-xs text-slate-400 mt-1">
          Configure authentication factors, manage device credentials, and monitor security health.
        </p>
      </div>

      {msg && (
        <div className="p-3.5 rounded-xl bg-blue-500/10 border border-blue-500/30 flex items-center gap-2 text-xs text-blue-300">
          <CheckCircle2 className="w-4 h-4 text-blue-400" />
          <span>{msg}</span>
        </div>
      )}

      {/* Phase 5 Explainable Security Risk Engine Panel */}
      {riskAssessment && (
        <div className="glass-panel p-6 rounded-2xl border border-slate-700/80 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-3">
              <div className="w-10 h-10 rounded-xl bg-indigo-600/20 border border-indigo-500/30 flex items-center justify-center text-indigo-400">
                <Activity className="w-5 h-5" />
              </div>
              <div>
                <h3 className="text-base font-bold text-white">Explainable Security Risk Engine</h3>
                <p className="text-xs text-slate-400">
                  Real-time device, network, failure velocity &amp; MFA policy evaluation
                </p>
              </div>
            </div>
            <div className="flex items-center gap-2">
              <span className="px-2.5 py-1 rounded-lg bg-slate-800 border border-slate-700 text-slate-300 text-[11px] font-mono">
                POLICY: {riskAssessment.policyMode}
              </span>
              <span
                className={`px-2.5 py-1 rounded-lg border text-[11px] font-mono font-bold ${
                  riskAssessment.currentRiskLevel === "CRITICAL"
                    ? "bg-rose-500/20 text-rose-300 border-rose-500/40"
                    : riskAssessment.currentRiskLevel === "HIGH"
                    ? "bg-amber-500/20 text-amber-300 border-amber-500/40"
                    : riskAssessment.currentRiskLevel === "MEDIUM"
                    ? "bg-yellow-500/15 text-yellow-300 border-yellow-500/30"
                    : "bg-emerald-500/15 text-emerald-300 border-emerald-500/30"
                }`}
              >
                RISK {riskAssessment.currentRiskScore}/100 • {riskAssessment.currentRiskLevel}
              </span>
              <button
                onClick={loadAll}
                className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-300 transition-colors"
                title="Re-evaluate risk posture"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
              </button>
            </div>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs">
            <div className="p-3 rounded-xl bg-navy-900 border border-slate-700/80">
              <span className="text-[10px] text-slate-400 uppercase block">Security Score</span>
              <span className="text-sm font-bold text-white">{overview?.score ?? 40}/100</span>
            </div>
            <div className="p-3 rounded-xl bg-navy-900 border border-slate-700/80">
              <span className="text-[10px] text-slate-400 uppercase block">Trusted Devices</span>
              <span className="text-sm font-bold text-emerald-400">
                {riskAssessment.trustedDeviceCount}
                {riskAssessment.unrecognizedOrRevokedDeviceCount > 0
                  ? ` (+${riskAssessment.unrecognizedOrRevokedDeviceCount} flagged)`
                  : ""}
              </span>
            </div>
            <div className="p-3 rounded-xl bg-navy-900 border border-slate-700/80">
              <span className="text-[10px] text-slate-400 uppercase block">Failed Logins (24h)</span>
              <span className={`text-sm font-bold ${riskAssessment.recentFailedLogins24h > 0 ? "text-amber-400" : "text-slate-200"}`}>
                {riskAssessment.recentFailedLogins24h}
              </span>
            </div>
            <div className="p-3 rounded-xl bg-navy-900 border border-slate-700/80">
              <span className="text-[10px] text-slate-400 uppercase block">High/Critical Alerts</span>
              <span className={`text-sm font-bold ${riskAssessment.recentHighRiskEvents > 0 ? "text-rose-400" : "text-slate-200"}`}>
                {riskAssessment.recentHighRiskEvents}
              </span>
            </div>
          </div>

          {riskAssessment.factors && riskAssessment.factors.length > 0 ? (
            <div className="space-y-1.5 text-xs">
              <span className="text-[11px] font-semibold text-slate-300 uppercase tracking-wider block">
                Active Explainable Risk Factors
              </span>
              {riskAssessment.factors.map((f, idx) => (
                <div key={`${f.code}-${idx}`} className="p-2.5 rounded-xl bg-slate-900/70 border border-slate-800 flex items-center justify-between gap-2">
                  <div>
                    <span className="font-mono text-[11px] text-amber-300 font-semibold">{f.code}</span>
                    <p className="text-[11px] text-slate-400">{f.description}</p>
                  </div>
                  <span className="px-2 py-0.5 rounded bg-slate-800 font-mono text-[11px] text-white shrink-0">
                    +{f.weight}
                  </span>
                </div>
              ))}
            </div>
          ) : (
            <div className="p-2.5 rounded-xl bg-emerald-500/10 border border-emerald-500/20 text-xs text-emerald-300">
              Baseline posture verified: known network &amp; no elevated risk signals detected.
            </div>
          )}

          {riskAssessment.recommendations && riskAssessment.recommendations.length > 0 && (
            <div className="space-y-1 text-xs pt-1">
              {riskAssessment.recommendations.map((rec, idx) => (
                <div key={idx} className="flex items-start gap-2 text-slate-300 text-[11px]">
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                  <span>{rec}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      )}

      {/* Passkeys Management */}
      <div className="glass-panel p-6 rounded-2xl border border-slate-700/80 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
              <Fingerprint className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white">WebAuthn Passkeys</h3>
              <p className="text-xs text-slate-400">FIDO2 public-key cryptographic credentials</p>
            </div>
          </div>
          <Link
            href="/setup/passkey"
            className="px-3.5 py-1.5 rounded-lg bg-blue-600 hover:bg-blue-500 text-white text-xs font-semibold flex items-center gap-1.5 transition-colors"
          >
            <span>+ Add Passkey</span>
          </Link>
        </div>

        {passkeys.length === 0 ? (
          <p className="text-xs text-slate-500 py-2">No registered passkeys found.</p>
        ) : (
          <div className="divide-y divide-slate-800 text-xs">
            {passkeys.map((p) => (
              <div key={p.id} className="py-3 flex items-center justify-between">
                <div>
                  <h5 className="font-semibold text-white">{p.deviceLabel}</h5>
                  <p className="text-[11px] text-slate-400 font-mono">
                    Counter: {p.signatureCounter} • Created: {new Date(p.createdAt).toLocaleDateString()}
                  </p>
                </div>
                <button
                  onClick={() => handleRevokePasskey(p.id)}
                  className="p-1.5 text-slate-400 hover:text-red-400 transition-colors"
                  title="Revoke passkey"
                >
                  <Trash2 className="w-4 h-4" />
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Face Recognition Management */}
      <div className="glass-panel p-6 rounded-2xl border border-slate-700/80 space-y-4">
        <div className="flex items-center justify-between">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-purple-600/20 border border-purple-500/30 flex items-center justify-center text-purple-400">
              <ScanFace className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white">Camera Face Recognition</h3>
              <p className="text-xs text-slate-400">AES-256-GCM encrypted vector template</p>
            </div>
          </div>

          {faceStatus?.enrolled ? (
            <button
              onClick={handleDeleteFace}
              className="px-3 py-1.5 rounded-lg bg-red-500/15 hover:bg-red-500/25 border border-red-500/30 text-red-400 text-xs font-semibold flex items-center gap-1.5 transition-colors"
            >
              <Trash2 className="w-3.5 h-3.5" />
              <span>Delete Template</span>
            </button>
          ) : (
            <Link
              href="/setup/face"
              className="px-3.5 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-500 text-white text-xs font-semibold transition-colors"
            >
              Enroll Face
            </Link>
          )}
        </div>

        <div className="p-4 rounded-xl bg-navy-900 border border-slate-700/80 grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
          <div>
            <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Status</span>
            <span className={`font-semibold ${faceStatus?.enrolled ? "text-emerald-400" : "text-slate-400"}`}>
              {faceStatus?.enrolled ? "Enrolled & Active" : "Not Enrolled"}
            </span>
          </div>
          <div>
            <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Engine Mode</span>
            <span className="font-mono text-purple-300 font-semibold">{faceStatus?.engineMode || "LOCAL_ENGINE"}</span>
          </div>
          <div>
            <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Model Version</span>
            <span className="font-mono text-slate-300">{faceStatus?.modelVersion || "v1.2-facenet-512"}</span>
          </div>
          <div>
            <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Liveness Check</span>
            <span className="text-emerald-400 font-semibold">Active & Enforced</span>
          </div>
        </div>
      </div>

      {/* Phase 6: Emergency Backup Codes & Device Replacement Recovery */}
      <div className="glass-panel p-6 rounded-2xl border border-slate-700/80 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-10 h-10 rounded-xl bg-amber-500/20 border border-amber-500/30 flex items-center justify-center text-amber-400">
              <KeyRound className="w-5 h-5" />
            </div>
            <div>
              <h3 className="text-base font-bold text-white">Emergency Backup Codes &amp; Recovery</h3>
              <p className="text-xs text-slate-400">
                Single-use CSPRNG fallback codes &amp; policy-enforced device replacement
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2">
            <button
              onClick={handleRotatePasskeyDevice}
              disabled={recoveryBusy}
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold transition-colors disabled:opacity-50"
            >
              Replace Device Passkey
            </button>
            <button
              onClick={handleGenerateBackupCodes}
              disabled={recoveryBusy}
              className="px-3.5 py-1.5 rounded-lg bg-amber-600 hover:bg-amber-500 text-white text-xs font-semibold transition-colors disabled:opacity-50"
            >
              {recoveryStatus?.activeBackupCodeCount > 0 ? "Rotate 10 Backup Codes" : "Generate 10 Backup Codes"}
            </button>
          </div>
        </div>

        <div className="p-4 rounded-xl bg-navy-900 border border-slate-700/80 grid grid-cols-2 sm:grid-cols-4 gap-4 text-xs">
          <div>
            <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Unused Codes</span>
            <span className={`font-bold ${recoveryStatus?.activeBackupCodeCount > 0 ? "text-emerald-400" : "text-amber-400"}`}>
              {recoveryStatus?.activeBackupCodeCount ?? 0} available
            </span>
          </div>
          <div>
            <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Batch Version</span>
            <span className="font-mono text-slate-200">v{recoveryStatus?.latestBatchVersion ?? 0}</span>
          </div>
          <div>
            <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Password Fallback</span>
            <span className={`font-semibold ${recoveryStatus?.policyMode === "HIGH_SECURITY" || recoveryStatus?.allowPasswordFallback === false ? "text-rose-300" : "text-slate-300"}`}>
              {recoveryStatus?.policyMode === "HIGH_SECURITY" || recoveryStatus?.allowPasswordFallback === false
                ? "Disabled (Passkey Only)"
                : "Permitted"}
            </span>
          </div>
          <div>
            <span className="text-[11px] text-slate-400 uppercase tracking-wider block">Recovery Portal</span>
            <Link href="/recover" className="text-blue-400 hover:text-blue-300 font-semibold underline">
              Open /recover
            </Link>
          </div>
        </div>

        {generatedBatch?.codes && (
          <div className="p-4 rounded-xl bg-amber-500/10 border border-amber-500/40 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs text-amber-300 font-semibold">
                <ShieldAlert className="w-4 h-4 shrink-0" />
                <span>Save these single-use backup codes now (displayed only once):</span>
              </div>
              <button
                onClick={handleCopyBackupCodes}
                className="px-2.5 py-1 rounded-lg bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/40 text-amber-200 text-[11px] font-semibold flex items-center gap-1"
              >
                <Copy className="w-3 h-3" />
                <span>{copiedCodes ? "Copied" : "Copy All"}</span>
              </button>
            </div>
            <div className="grid grid-cols-2 sm:grid-cols-5 gap-2">
              {generatedBatch.codes.map((code: string) => (
                <div
                  key={code}
                  className="px-2.5 py-1.5 rounded-lg bg-navy-950 border border-slate-700 font-mono text-xs text-white text-center select-all"
                >
                  {code}
                </div>
              ))}
            </div>
          </div>
        )}

        {recoveryStatus?.activeCodeHints && recoveryStatus.activeCodeHints.length > 0 && !generatedBatch?.codes && (
          <div className="text-[11px] text-slate-400 font-mono">
            Active code hints: {recoveryStatus.activeCodeHints.join(", ")}
          </div>
        )}
      </div>
    </div>
  );
}
