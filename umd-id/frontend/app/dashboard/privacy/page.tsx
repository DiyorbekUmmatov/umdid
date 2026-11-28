"use client";

import React, { useEffect, useState } from "react";
import { FileCheck, Shield, Trash2, AlertTriangle, CheckCircle2 } from "lucide-react";
import { api } from "@/lib/api";

export default function PrivacyPage() {
  const [consents, setConsents] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [msg, setMsg] = useState<string | null>(null);

  useEffect(() => {
    loadConsents();
  }, []);

  const loadConsents = async () => {
    setLoading(true);
    try {
      const c = await api.consent.list();
      setConsents(c);
    } finally {
      setLoading(false);
    }
  };

  const handleRevokeConsent = async (id: string) => {
    if (!confirm("Revoking this consent may limit biometric authentication features. Continue?")) return;
    try {
      await api.consent.revoke(id);
      setMsg("Consent record revoked.");
      await loadConsents();
    } catch (err: any) {
      alert(err.message);
    }
  };

  const handleDeleteBiometrics = async () => {
    if (!confirm("Are you sure you want to completely erase all your encrypted biometric templates?")) return;
    try {
      await api.face.deleteProfile();
      setMsg("Biometric face templates have been permanently destroyed.");
    } catch (err: any) {
      alert(err.message);
    }
  };

  const handleDeleteAccount = async () => {
    if (!confirm("WARNING: This will permanently delete your UMD ID identity and all associated credentials. Proceed?")) return;
    try {
      await api.users.deleteMe();
      await api.auth.logout();
      window.location.href = "/register";
    } catch (err: any) {
      alert(err.message);
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div>
        <h1 className="text-2xl font-bold text-white">Privacy & Biometric Governance</h1>
        <p className="text-xs text-slate-400 mt-1">
          Full user autonomy over biometric records, consent tracking, and GDPR data erasure.
        </p>
      </div>

      {msg && (
        <div className="p-3.5 rounded-xl bg-blue-500/10 border border-blue-500/30 flex items-center gap-2 text-xs text-blue-300">
          <CheckCircle2 className="w-4 h-4 text-blue-400" />
          <span>{msg}</span>
        </div>
      )}

      {/* Consent Records */}
      <div className="glass-panel p-6 rounded-2xl border border-slate-700/80 space-y-4">
        <h3 className="text-base font-bold text-white flex items-center gap-2">
          <FileCheck className="w-4 h-4 text-blue-400" />
          <span>Active Privacy Consents</span>
        </h3>

        {consents.length === 0 ? (
          <p className="text-xs text-slate-500 py-2">No active consent records found.</p>
        ) : (
          <div className="divide-y divide-slate-800 text-xs">
            {consents.map((c) => (
              <div key={c.id} className="py-3 flex items-center justify-between">
                <div>
                  <h5 className="font-semibold text-white">{c.consentType}</h5>
                  <p className="text-[11px] text-slate-400 font-mono">
                    Policy Version: {c.policyVersion} • Granted: {new Date(c.createdAt).toLocaleDateString()}
                  </p>
                </div>
                <button
                  onClick={() => handleRevokeConsent(c.id)}
                  className="px-2.5 py-1 rounded bg-slate-800 hover:bg-red-500/20 text-slate-400 hover:text-red-400 text-[11px] transition-colors"
                >
                  Revoke Consent
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Danger Zone */}
      <div className="glass-panel p-6 rounded-2xl border border-red-500/30 space-y-4">
        <h3 className="text-base font-bold text-red-400 flex items-center gap-2">
          <AlertTriangle className="w-4 h-4" />
          <span>Data Erasure & Account Termination</span>
        </h3>

        <div className="divide-y divide-slate-800/80 text-xs">
          <div className="py-3.5 flex items-center justify-between">
            <div>
              <h5 className="font-semibold text-white">Erase Biometric Templates</h5>
              <p className="text-[11px] text-slate-400">
                Permanently wipes all encrypted facial feature vectors and enrollment records.
              </p>
            </div>
            <button
              onClick={handleDeleteBiometrics}
              className="px-3.5 py-2 rounded-xl bg-red-500/15 hover:bg-red-500/25 border border-red-500/30 text-red-400 font-semibold transition-colors"
            >
              Wipe Biometrics
            </button>
          </div>

          <div className="py-3.5 flex items-center justify-between">
            <div>
              <h5 className="font-semibold text-white">Delete Entire Account</h5>
              <p className="text-[11px] text-slate-400">
                Revokes all sessions, passkeys, biometric identities, and profile records permanently.
              </p>
            </div>
            <button
              onClick={handleDeleteAccount}
              className="px-3.5 py-2 rounded-xl bg-red-600 hover:bg-red-500 text-white font-semibold transition-colors"
            >
              Delete Account
            </button>
          </div>
        </div>
      </div>
    </div>
  );
}
