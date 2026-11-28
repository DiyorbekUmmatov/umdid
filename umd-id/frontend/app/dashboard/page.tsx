"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import {
  ShieldCheck,
  Fingerprint,
  ScanFace,
  Lock,
  CheckCircle2,
  AlertTriangle,
  ArrowRight,
  Clock,
  Sparkles,
} from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { api } from "@/lib/api";

export default function DashboardOverviewPage() {
  const { t } = useTranslation();

  const [user, setUser] = useState<any>(null);
  const [overview, setOverview] = useState<any>(null);
  const [recentLogins, setRecentLogins] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      api.users.getMe().catch(() => null),
      api.security.getOverview().catch(() => null),
      api.security.getLoginHistory().catch(() => []),
    ]).then(([u, o, lh]) => {
      setUser(u);
      setOverview(o);
      setRecentLogins(lh.slice(0, 5));
      setLoading(false);
    });
  }, []);

  return (
    <div className="space-y-6">
      {/* Welcome Banner */}
      <div className="glass-panel-glow p-6 sm:p-8 rounded-3xl relative overflow-hidden">
        <div className="flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 text-xs font-mono uppercase text-blue-400 font-semibold mb-1">
              <Sparkles className="w-4 h-4" />
              <span>Biometric Security Hub</span>
            </div>
            <h1 className="text-2xl sm:text-3xl font-extrabold text-white">
              {t("dashboard.welcome")}, {user?.firstName || "User"}!
            </h1>
            <p className="text-xs sm:text-sm text-slate-400 mt-1">
              Your digital identity is guarded by enterprise FIDO2 passkeys and AES-256 encrypted facial templates.
            </p>
          </div>

          {/* Security Score Widget */}
          <div className="flex items-center gap-3 bg-navy-900/80 border border-slate-700/80 px-4 py-2.5 rounded-2xl">
            <div className="relative w-12 h-12 flex items-center justify-center">
              <svg className="w-full h-full -rotate-90" viewBox="0 0 36 36">
                <path
                  className="text-slate-800"
                  strokeWidth="3.5"
                  stroke="currentColor"
                  fill="none"
                  d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                />
                <path
                  className="text-blue-500"
                  strokeDasharray={`${overview?.score || 40}, 100`}
                  strokeWidth="3.5"
                  strokeLinecap="round"
                  stroke="currentColor"
                  fill="none"
                  d="M18 2.0845 a 15.9155 15.9155 0 0 1 0 31.831 a 15.9155 15.9155 0 0 1 0 -31.831"
                />
              </svg>
              <span className="absolute text-xs font-mono font-bold text-white">
                {overview?.score || 40}%
              </span>
            </div>
            <div>
              <span className="text-[10px] uppercase font-bold text-slate-400 tracking-wider block">
                {t("dashboard.securityScore")}
              </span>
              <span className="text-xs font-semibold text-emerald-400">
                {overview?.score >= 80 ? "High Assurance" : "Good Protection"}
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Authentication Methods Status Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-5">
        {/* Passkeys Card */}
        <div className="glass-panel p-6 rounded-2xl space-y-4 border border-slate-700/80">
          <div className="flex items-center justify-between">
            <div className="w-10 h-10 rounded-xl bg-blue-600/20 border border-blue-500/30 flex items-center justify-center text-blue-400">
              <Fingerprint className="w-5 h-5" />
            </div>
            <span
              className={`px-2.5 py-0.5 rounded-full text-xs font-semibold ${
                overview?.hasPasskeys
                  ? "bg-emerald-500/20 text-emerald-400 border border-emerald-500/30"
                  : "bg-slate-800 text-slate-400"
              }`}
            >
              {overview?.hasPasskeys
                ? `${overview.passkeyCount} Passkey${overview.passkeyCount > 1 ? "s" : ""} Active`
                : "Not Configured"}
            </span>
          </div>

          <div>
            <h4 className="text-base font-bold text-white">FIDO2 / WebAuthn Passkeys</h4>
            <p className="text-xs text-slate-400 mt-1">
              Phishing-resistant device biometrics (Touch ID, Face ID, Windows Hello).
            </p>
          </div>

          <Link
            href="/setup/passkey"
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-blue-400 hover:text-blue-300"
          >
            <span>Configure Passkeys</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>

        {/* Face Recognition Card */}
        <div className="glass-panel p-6 rounded-2xl space-y-4 border border-slate-700/80">
          <div className="flex items-center justify-between">
            <div className="w-10 h-10 rounded-xl bg-purple-600/20 border border-purple-500/30 flex items-center justify-center text-purple-400">
              <ScanFace className="w-5 h-5" />
            </div>
            <span
              className={`px-2.5 py-0.5 rounded-full text-xs font-semibold ${
                overview?.hasFaceRecognition
                  ? "bg-emerald-500/20 text-emerald-400 border border-emerald-500/30"
                  : "bg-slate-800 text-slate-400"
              }`}
            >
              {overview?.hasFaceRecognition ? "Enrolled & Encrypted" : "Not Enrolled"}
            </span>
          </div>

          <div>
            <h4 className="text-base font-bold text-white">Camera Face Recognition</h4>
            <p className="text-xs text-slate-400 mt-1">
              Independent vector biometric matching with active liveness defense.
            </p>
          </div>

          <Link
            href="/setup/face"
            className="inline-flex items-center gap-1.5 text-xs font-semibold text-purple-400 hover:text-purple-300"
          >
            <span>Manage Face Identity</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </Link>
        </div>
      </div>

      {/* Recommendations */}
      {overview?.recommendations?.length > 0 && (
        <div className="glass-panel p-5 rounded-2xl border border-slate-700/80 space-y-2">
          <h4 className="text-xs font-bold text-slate-300 flex items-center gap-2">
            <AlertTriangle className="w-4 h-4 text-amber-400" />
            <span>Security Recommendations</span>
          </h4>
          <ul className="space-y-1.5 text-xs text-slate-400">
            {overview.recommendations.map((rec: string, i: number) => (
              <li key={i} className="flex items-center gap-2">
                <span className="w-1.5 h-1.5 rounded-full bg-blue-500" />
                <span>{rec}</span>
              </li>
            ))}
          </ul>
        </div>
      )}

      {/* Recent Login History */}
      <div className="glass-panel p-6 rounded-2xl border border-slate-700/80 space-y-4">
        <div className="flex items-center justify-between">
          <h3 className="text-sm font-bold text-white flex items-center gap-2">
            <Clock className="w-4 h-4 text-slate-400" />
            <span>{t("dashboard.recentLogins")}</span>
          </h3>
          <Link href="/dashboard/activity" className="text-xs text-blue-400 hover:underline">
            View All Activity
          </Link>
        </div>

        {recentLogins.length === 0 ? (
          <p className="text-xs text-slate-500 py-3">No login history recorded yet.</p>
        ) : (
          <div className="divide-y divide-slate-800 text-xs">
            {recentLogins.map((lh) => (
              <div key={lh.id} className="py-2.5 flex items-center justify-between">
                <div className="flex items-center gap-2.5">
                  <span
                    className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold ${
                      lh.authMethod === "PASSKEY"
                        ? "bg-blue-500/15 text-blue-400"
                        : lh.authMethod === "FACE"
                        ? "bg-purple-500/15 text-purple-400"
                        : "bg-slate-700 text-slate-300"
                    }`}
                  >
                    {lh.authMethod}
                  </span>
                  <span className="text-slate-300">{lh.location || "Local Client"}</span>
                </div>
                <div className="flex items-center gap-3 text-slate-400 font-mono text-[11px]">
                  <span>{new Date(lh.createdAt).toLocaleString()}</span>
                  <span className={lh.success ? "text-emerald-400" : "text-rose-400"}>
                    {lh.success ? "Success" : "Failed"}
                  </span>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}
