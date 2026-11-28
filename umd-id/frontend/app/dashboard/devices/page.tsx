"use client";

import React, { useEffect, useState } from "react";
import {
  Laptop,
  Globe,
  ShieldCheck,
  ShieldAlert,
  ShieldX,
  LogOut,
  RefreshCw,
  CheckCircle2,
  Ban,
  Trash2,
} from "lucide-react";
import { api } from "@/lib/api";

function riskBadgeClass(level?: string) {
  switch ((level || "LOW").toUpperCase()) {
    case "CRITICAL":
      return "bg-rose-500/20 text-rose-300 border-rose-500/40";
    case "HIGH":
      return "bg-amber-500/20 text-amber-300 border-amber-500/40";
    case "MEDIUM":
      return "bg-yellow-500/15 text-yellow-300 border-yellow-500/30";
    default:
      return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
  }
}

function trustBadgeClass(trustLevel?: string, isTrusted?: boolean) {
  const status = (trustLevel || (isTrusted ? "TRUSTED" : "UNTRUSTED")).toUpperCase();
  if (status === "TRUSTED") return "bg-emerald-500/15 text-emerald-300 border-emerald-500/30";
  if (status === "RECOGNIZED") return "bg-amber-500/15 text-amber-300 border-amber-500/30";
  return "bg-rose-500/15 text-rose-300 border-rose-500/30";
}

export default function DevicesPage() {
  const [sessions, setSessions] = useState<any[]>([]);
  const [devices, setDevices] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [actionMsg, setActionMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  useEffect(() => {
    loadDevices();
  }, []);

  const loadDevices = async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const [s, d] = await Promise.all([
        api.security.getSessions().catch(() => []),
        api.security.getDevices().catch(() => []),
      ]);
      setSessions(s);
      setDevices(d);
    } finally {
      setLoading(false);
    }
  };

  const handleRevokeSession = async (id: string) => {
    setActionMsg(null);
    setErrorMsg(null);
    try {
      await api.security.revokeSession(id);
      setActionMsg("Session and associated refresh token family revoked.");
      await loadDevices();
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to revoke session");
    }
  };

  const handleLogoutAll = async () => {
    if (!confirm("Are you sure you want to log out all active sessions and invalidate all refresh token families?")) return;
    try {
      await api.security.logoutAll();
      window.location.href = "/login";
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to log out all sessions");
    }
  };

  const handleTrustDevice = async (id: string) => {
    setActionMsg(null);
    setErrorMsg(null);
    try {
      await api.security.trustDevice(id);
      setActionMsg("Device trust approved.");
      await loadDevices();
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to approve device trust");
    }
  };

  const handleUntrustDevice = async (id: string) => {
    setActionMsg(null);
    setErrorMsg(null);
    try {
      await api.security.untrustDevice(id);
      setActionMsg("Device marked untrusted; future logins will elevate risk score.");
      await loadDevices();
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to mark device untrusted");
    }
  };

  const handleRevokeDevice = async (id: string) => {
    setActionMsg(null);
    setErrorMsg(null);
    try {
      await api.security.revokeDevice(id);
      setActionMsg("Device permanently revoked.");
      await loadDevices();
    } catch (err: any) {
      setErrorMsg(err.message || "Failed to revoke device");
    }
  };

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h1 className="text-2xl font-bold text-white">Active Sessions &amp; Trusted Devices</h1>
          <p className="text-xs text-slate-400 mt-1">
            Inspect active token families, approve recognized devices, and revoke compromised endpoints.
          </p>
        </div>
        <div className="flex items-center gap-2">
          <button
            onClick={loadDevices}
            disabled={loading}
            className="px-3 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold flex items-center gap-1.5 transition-colors"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`} />
            <span>Refresh</span>
          </button>
          <button
            onClick={handleLogoutAll}
            className="px-3.5 py-2 rounded-xl bg-red-500/15 hover:bg-red-500/25 border border-red-500/30 text-red-400 text-xs font-semibold flex items-center gap-2 transition-colors"
          >
            <LogOut className="w-3.5 h-3.5" />
            <span>Log Out All Devices</span>
          </button>
        </div>
      </div>

      {actionMsg && (
        <div className="p-3 rounded-xl bg-emerald-500/10 border border-emerald-500/30 text-emerald-300 text-xs flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{actionMsg}</span>
        </div>
      )}

      {errorMsg && (
        <div className="p-3 rounded-xl bg-rose-500/10 border border-rose-500/30 text-rose-300 text-xs flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 shrink-0" />
          <span>{errorMsg}</span>
        </div>
      )}

      {/* Active Sessions */}
      <div className="glass-panel p-6 rounded-2xl border border-slate-700/80 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-bold text-white flex items-center gap-2">
            <Laptop className="w-4 h-4 text-blue-400" />
            <span>Active Authenticated Sessions ({sessions.length})</span>
          </h3>
          <span className="text-[11px] font-mono text-slate-400">Token family bound</span>
        </div>

        {sessions.length === 0 ? (
          <p className="text-xs text-slate-500 py-3">No active sessions found.</p>
        ) : (
          <div className="divide-y divide-slate-800 text-xs">
            {sessions.map((s) => (
              <div key={s.id} className="py-3 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                <div className="flex items-center gap-3">
                  <div className="w-9 h-9 rounded-xl bg-slate-800 border border-slate-700 flex items-center justify-center text-slate-300 shrink-0">
                    <Globe className="w-4 h-4" />
                  </div>
                  <div className="space-y-0.5">
                    <div className="flex flex-wrap items-center gap-2">
                      <h5 className="font-semibold text-white">{s.deviceName || "Web Client"}</h5>
                      <span className={`px-1.5 py-0.5 rounded border text-[10px] font-mono ${riskBadgeClass(s.riskLevel)}`}>
                        RISK {s.riskScore ?? 0} ({s.riskLevel || "LOW"})
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 font-mono">
                      IP: {s.ipAddress || "127.0.0.1"} • Last active: {new Date(s.lastActiveAt).toLocaleString()}
                      {s.tokenFamilyId ? ` • Family: ${String(s.tokenFamilyId).slice(0, 8)}` : ""}
                    </p>
                  </div>
                </div>

                <button
                  onClick={() => handleRevokeSession(s.id)}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-red-500/20 border border-slate-700 hover:border-red-500/40 text-slate-300 hover:text-red-300 text-[11px] font-semibold transition-colors self-start sm:self-center"
                >
                  Revoke Session
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* Trusted & Recognized Devices */}
      <div className="glass-panel p-6 rounded-2xl border border-slate-700/80 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-base font-bold text-white flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span>Registered Devices &amp; Trust Lifecycle ({devices.length})</span>
          </h3>
        </div>

        {devices.length === 0 ? (
          <p className="text-xs text-slate-500 py-3">No device fingerprints registered yet.</p>
        ) : (
          <div className="divide-y divide-slate-800 text-xs">
            {devices.map((d) => {
              const status = (d.trustLevel || (d.isTrusted ? "TRUSTED" : "UNTRUSTED")).toUpperCase();
              return (
                <div key={d.id} className="py-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                  <div className="flex items-start gap-3">
                    <div className="w-9 h-9 rounded-xl bg-slate-800 border border-slate-700 flex items-center justify-center text-slate-300 shrink-0 mt-0.5">
                      {status === "TRUSTED" ? (
                        <ShieldCheck className="w-4 h-4 text-emerald-400" />
                      ) : status === "RECOGNIZED" ? (
                        <ShieldAlert className="w-4 h-4 text-amber-400" />
                      ) : (
                        <ShieldX className="w-4 h-4 text-rose-400" />
                      )}
                    </div>
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <h5 className="font-semibold text-white">{d.deviceName || "Browser Client"}</h5>
                        <span className={`px-1.5 py-0.5 rounded border text-[10px] font-mono ${trustBadgeClass(d.trustLevel, d.isTrusted)}`}>
                          {status}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400 font-mono">
                        {d.operatingSystem || "Unknown OS"} • {d.browser || "Unknown Browser"} • Last IP: {d.lastIp || "127.0.0.1"}
                      </p>
                      <p className="text-[11px] text-slate-500 font-mono">
                        Last seen: {new Date(d.lastSeenAt).toLocaleString()}
                        {d.deviceFingerprint ? ` • FP: ${d.deviceFingerprint}` : ""}
                      </p>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {!d.isTrusted && (
                      <button
                        onClick={() => handleTrustDevice(d.id)}
                        className="px-2.5 py-1.5 rounded-lg bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-500/40 text-emerald-300 text-[11px] font-semibold flex items-center gap-1 transition-colors"
                      >
                        <CheckCircle2 className="w-3.5 h-3.5" />
                        <span>Approve Trust</span>
                      </button>
                    )}
                    {d.isTrusted && (
                      <button
                        onClick={() => handleUntrustDevice(d.id)}
                        className="px-2.5 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/35 text-amber-300 text-[11px] font-semibold flex items-center gap-1 transition-colors"
                      >
                        <Ban className="w-3.5 h-3.5" />
                        <span>Untrust</span>
                      </button>
                    )}
                    {status !== "REVOKED" && (
                      <button
                        onClick={() => handleRevokeDevice(d.id)}
                        className="px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-rose-500/20 border border-slate-700 hover:border-rose-500/40 text-slate-300 hover:text-rose-300 text-[11px] font-semibold flex items-center gap-1 transition-colors"
                      >
                        <Trash2 className="w-3.5 h-3.5" />
                        <span>Revoke</span>
                      </button>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
