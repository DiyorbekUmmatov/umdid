"use client";

import React, { useEffect, useState } from "react";
import { History, Shield, CheckCircle2, XCircle, AlertCircle } from "lucide-react";
import { api } from "@/lib/api";

export default function ActivityPage() {
  const [history, setHistory] = useState<any[]>([]);
  const [events, setEvents] = useState<any[]>([]);
  const [tab, setTab] = useState<"logins" | "events">("logins");
  const [loading, setLoading] = useState(true);

  useEffect(() => {
    Promise.all([
      api.security.getLoginHistory().catch(() => []),
      api.security.getEvents().catch(() => []),
    ]).then(([h, e]) => {
      setHistory(h);
      setEvents(e);
      setLoading(false);
    });
  }, []);

  return (
    <div className="space-y-6 max-w-4xl">
      <div className="flex items-center justify-between">
        <div>
          <h1 className="text-2xl font-bold text-white">Security & Audit History</h1>
          <p className="text-xs text-slate-400 mt-1">Full immutable audit logs of logins, challenge verifications, and security events.</p>
        </div>

        {/* Tab switch */}
        <div className="flex bg-navy-900 border border-slate-700/80 rounded-xl p-1 text-xs">
          <button
            onClick={() => setTab("logins")}
            className={`px-3 py-1.5 rounded-lg font-semibold transition-all ${
              tab === "logins" ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white"
            }`}
          >
            Login Attempts
          </button>
          <button
            onClick={() => setTab("events")}
            className={`px-3 py-1.5 rounded-lg font-semibold transition-all ${
              tab === "events" ? "bg-blue-600 text-white" : "text-slate-400 hover:text-white"
            }`}
          >
            Security Events
          </button>
        </div>
      </div>

      <div className="glass-panel p-6 rounded-2xl border border-slate-700/80">
        {tab === "logins" ? (
          <div>
            <h3 className="text-sm font-bold text-white mb-4">Authentication Logs</h3>
            {history.length === 0 ? (
              <p className="text-xs text-slate-500 py-4">No login logs recorded.</p>
            ) : (
              <div className="divide-y divide-slate-800 text-xs">
                {history.map((h) => (
                  <div key={h.id} className="py-3.5 flex items-start justify-between gap-4">
                    <div className="flex items-start gap-3">
                      {h.success ? (
                        <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
                      ) : (
                        <XCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                      )}
                      <div className="space-y-1">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-semibold text-white">{h.authMethod}</span>
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                              h.success ? "bg-emerald-500/15 text-emerald-400" : "bg-rose-500/15 text-rose-400"
                            }`}
                          >
                            {h.success ? "SUCCESS" : "FAILED"}
                          </span>
                          <span
                            className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                              h.riskLevel === "CRITICAL"
                                ? "bg-rose-500/20 text-rose-300"
                                : h.riskLevel === "HIGH"
                                ? "bg-amber-500/20 text-amber-300"
                                : h.riskLevel === "MEDIUM"
                                ? "bg-yellow-500/15 text-yellow-300"
                                : "bg-slate-800 text-slate-300"
                            }`}
                          >
                            RISK {h.riskScore ?? 0} ({h.riskLevel || "LOW"})
                          </span>
                          {h.escalated && (
                            <span className="px-1.5 py-0.5 rounded text-[10px] font-mono bg-purple-500/20 text-purple-300">
                              MFA ESCALATED
                            </span>
                          )}
                        </div>
                        <p className="text-[11px] text-slate-400 font-mono">
                          IP: {h.ipAddress || "127.0.0.1"} • {h.location || "Network Verified"} • {h.failureReason || "Authenticated cleanly"}
                        </p>
                        {h.riskFactors && (
                          <p className="text-[11px] text-slate-500 font-mono break-all">
                            Signals: {h.riskFactors}
                          </p>
                        )}
                      </div>
                    </div>
                    <span className="text-[11px] text-slate-400 font-mono shrink-0">
                      {new Date(h.createdAt).toLocaleString()}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        ) : (
          <div>
            <h3 className="text-sm font-bold text-white mb-4">Security Lifecycle Audit</h3>
            {events.length === 0 ? (
              <p className="text-xs text-slate-500 py-4">No security events recorded.</p>
            ) : (
              <div className="divide-y divide-slate-800 text-xs">
                {events.map((e) => (
                  <div key={e.id} className="py-3.5 flex items-start justify-between gap-4">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-semibold text-white">{e.eventType}</span>
                        <span
                          className={`px-1.5 py-0.5 rounded text-[10px] font-mono ${
                            e.severity === "CRITICAL"
                              ? "bg-rose-500/20 text-rose-300"
                              : e.severity === "HIGH"
                              ? "bg-amber-500/20 text-amber-300"
                              : e.severity === "WARNING"
                              ? "bg-yellow-500/15 text-yellow-300"
                              : "bg-blue-500/15 text-blue-400"
                          }`}
                        >
                          {e.severity}
                        </span>
                      </div>
                      <p className="text-[11px] text-slate-400">{e.description}</p>
                      {e.metadataJson && (
                        <p className="text-[10px] text-slate-500 font-mono break-all">
                          {e.metadataJson}
                        </p>
                      )}
                    </div>
                    <span className="text-[11px] text-slate-400 font-mono shrink-0">
                      {new Date(e.createdAt).toLocaleString()}
                    </span>
                  </div>
                ))}
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
