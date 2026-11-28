"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { Fingerprint, Plus, Trash2, CheckCircle2, AlertCircle, ShieldCheck, Laptop, Smartphone, Key } from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { api } from "@/lib/api";
import { performPasskeyRegistration, isPasskeySupported } from "@/lib/webauthn";

export default function SetupPasskeyPage() {
  const { t } = useTranslation();

  const [supported, setSupported] = useState<boolean | null>(null);
  const [deviceLabel, setDeviceLabel] = useState("");
  const [passkeys, setPasskeys] = useState<any[]>([]);
  const [loading, setLoading] = useState(false);
  const [registering, setRegistering] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  useEffect(() => {
    isPasskeySupported().then(setSupported);
    loadPasskeys();
  }, []);

  const loadPasskeys = async () => {
    try {
      setLoading(true);
      const list = await api.passkeys.listPasskeys();
      setPasskeys(list);
    } catch {
      // User might be logged out or no passkeys
    } finally {
      setLoading(false);
    }
  };

  const handleRegisterPasskey = async () => {
    setError(null);
    setSuccess(null);
    setRegistering(true);

    try {
      const options = await api.passkeys.getRegistrationOptions();
      const attestation = await performPasskeyRegistration(options);
      await api.passkeys.verifyRegistration({
        ...attestation,
        deviceLabel: deviceLabel.trim() || undefined,
      });

      setSuccess("New passkey successfully enrolled and bound to your account!");
      setDeviceLabel("");
      await loadPasskeys();
    } catch (err: any) {
      setError(err.message || "Failed to register passkey.");
    } finally {
      setRegistering(false);
    }
  };

  const handleRevoke = async (id: string) => {
    if (!confirm("Are you sure you want to revoke this passkey?")) return;
    try {
      await api.passkeys.revokePasskey(id);
      setSuccess("Passkey revoked successfully.");
      await loadPasskeys();
    } catch (err: any) {
      setError(err.message || "Failed to revoke passkey.");
    }
  };

  return (
    <div className="max-w-4xl mx-auto px-4 py-10 w-full space-y-8">
      {/* Page Title */}
      <div>
        <div className="flex items-center gap-2 text-xs font-mono uppercase text-blue-400 font-semibold mb-1">
          <Fingerprint className="w-4 h-4" />
          <span>FIDO2 / WebAuthn Configuration</span>
        </div>
        <h1 className="text-3xl font-extrabold text-white">{t("passkey.title")}</h1>
        <p className="text-sm text-slate-400 mt-1">{t("passkey.subtitle")}</p>
      </div>

      {/* Compatibility Banner */}
      <div className="glass-panel p-5 rounded-2xl flex items-center justify-between border border-slate-700/80">
        <div className="flex items-center gap-3">
          <div className="w-10 h-10 rounded-xl bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
            <ShieldCheck className="w-5 h-5" />
          </div>
          <div>
            <h4 className="text-sm font-semibold text-white">Device Authenticator Support</h4>
            <p className="text-xs text-slate-400">
              {supported === null
                ? "Checking browser biometric capability..."
                : supported
                ? t("passkey.supported")
                : "WebAuthn is not supported in this browser environment."}
            </p>
          </div>
        </div>
        <span className={`px-2.5 py-1 rounded-full text-xs font-semibold ${supported ? "bg-emerald-500/20 text-emerald-400 border border-emerald-500/30" : "bg-amber-500/20 text-amber-400"}`}>
          {supported ? "Supported" : "Unsupported"}
        </span>
      </div>

      {/* Alerts */}
      {error && (
        <div className="p-3.5 rounded-xl bg-red-500/10 border border-red-500/30 flex items-start gap-2.5 text-xs text-red-300">
          <AlertCircle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
          <span>{error}</span>
        </div>
      )}
      {success && (
        <div className="p-3.5 rounded-xl bg-emerald-500/10 border border-emerald-500/30 flex items-start gap-2.5 text-xs text-emerald-300">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          <span>{success}</span>
        </div>
      )}

      {/* Add New Passkey Card */}
      <div className="glass-panel-glow p-6 rounded-2xl space-y-4">
        <h3 className="text-base font-bold text-white flex items-center gap-2">
          <Plus className="w-4 h-4 text-blue-400" />
          <span>{t("passkey.registerNew")}</span>
        </h3>
        <p className="text-xs text-slate-300">
          Touch ID, Face ID, or Windows Hello prompts will open securely on your operating system.
        </p>

        <div className="flex flex-col sm:flex-row gap-3">
          <input
            type="text"
            value={deviceLabel}
            onChange={(e) => setDeviceLabel(e.target.value)}
            placeholder="e.g. MacBook Pro Touch ID, Work Laptop Windows Hello"
            className="flex-1 px-4 py-2.5 rounded-xl bg-navy-900 border border-slate-700 text-sm text-white placeholder-slate-500 outline-none"
          />
          <button
            onClick={handleRegisterPasskey}
            disabled={registering}
            className="px-6 py-2.5 rounded-xl font-semibold bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white text-xs shadow-lg shadow-blue-600/30 transition-all flex items-center justify-center gap-2 disabled:opacity-50"
          >
            <Fingerprint className="w-4 h-4" />
            <span>{registering ? "Prompting Device..." : "Enroll Passkey"}</span>
          </button>
        </div>
      </div>

      {/* Registered Passkeys List */}
      <div className="glass-panel p-6 rounded-2xl space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-bold text-white">{t("passkey.registeredDevices")}</h3>
          <span className="text-xs text-slate-400">{passkeys.length} active credentials</span>
        </div>

        {passkeys.length === 0 ? (
          <div className="py-8 text-center text-xs text-slate-500">
            No passkeys registered yet. Enroll your first device above for instant passwordless sign-in.
          </div>
        ) : (
          <div className="divide-y divide-slate-800">
            {passkeys.map((p) => (
              <div key={p.id} className="py-3.5 flex items-center justify-between">
                <div className="flex items-center gap-3">
                  <div className="w-9 h-9 rounded-xl bg-slate-800 border border-slate-700 flex items-center justify-center text-blue-400">
                    <Key className="w-4 h-4" />
                  </div>
                  <div>
                    <h5 className="text-sm font-semibold text-white">{p.deviceLabel}</h5>
                    <div className="flex items-center gap-3 text-xs text-slate-400 font-mono mt-0.5">
                      <span>Counter: {p.signatureCounter}</span>
                      <span>•</span>
                      <span>Enrolled: {p.createdAt ? new Date(p.createdAt).toLocaleDateString() : "Active"}</span>
                    </div>
                  </div>
                </div>

                <div className="flex items-center gap-2">
                  <span className="px-2 py-0.5 rounded text-[11px] font-mono bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                    {t("passkey.status")}
                  </span>
                  <button
                    onClick={() => handleRevoke(p.id)}
                    className="p-1.5 text-slate-400 hover:text-red-400 transition-colors"
                    title={t("passkey.revoke")}
                  >
                    <Trash2 className="w-4 h-4" />
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
