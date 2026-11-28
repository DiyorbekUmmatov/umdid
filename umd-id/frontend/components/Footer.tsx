"use client";

import React from "react";
import Link from "next/link";
import { ShieldCheck, Lock, Cpu, Eye, FileText, CheckCircle2 } from "lucide-react";
import { useTranslation } from "@/lib/i18n";

export function Footer() {
  const { t } = useTranslation();

  return (
    <footer className="w-full border-t border-slate-800/80 bg-navy-900/90 text-slate-400 text-xs">
      <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-10">
        <div className="grid grid-cols-1 md:grid-cols-4 gap-8">
          <div className="space-y-3">
            <div className="flex items-center gap-2">
              <div className="w-6 h-6 rounded-lg bg-blue-600 flex items-center justify-center text-white">
                <ShieldCheck className="w-3.5 h-3.5" />
              </div>
              <span className="font-bold text-white text-sm">UMD ID Platform</span>
            </div>
            <p className="text-slate-400 leading-relaxed">
              Enterprise Standalone Passwordless Biometric Infrastructure with FIDO2 WebAuthn Passkeys & Camera Vector Recognition.
            </p>
            <div className="flex items-center gap-2 text-emerald-400 font-mono text-[11px]">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>AES-256-GCM Secure Encryption</span>
            </div>
          </div>

          <div>
            <h4 className="font-semibold text-slate-200 uppercase tracking-wider mb-3 text-[11px]">
              Authentication Methods
            </h4>
            <ul className="space-y-2">
              <li className="flex items-center gap-1.5 hover:text-white transition-colors">
                <Cpu className="w-3.5 h-3.5 text-blue-400" />
                <span>WebAuthn FIDO2 Passkeys</span>
              </li>
              <li className="flex items-center gap-1.5 hover:text-white transition-colors">
                <Eye className="w-3.5 h-3.5 text-purple-400" />
                <span>Independent Face Recognition</span>
              </li>
              <li className="flex items-center gap-1.5 hover:text-white transition-colors">
                <Lock className="w-3.5 h-3.5 text-slate-400" />
                <span>BCrypt Secure Password Fallback</span>
              </li>
            </ul>
          </div>

          <div>
            <h4 className="font-semibold text-slate-200 uppercase tracking-wider mb-3 text-[11px]">
              Compliance & Security
            </h4>
            <ul className="space-y-2">
              <li>No Raw Face Images Stored</li>
              <li>Keys Outside Database (Env-injected)</li>
              <li>Active Anti-Spoofing Liveness</li>
              <li>Single-Use Cryptographic Challenges</li>
              <li>Strict HttpOnly SameSite Cookies</li>
            </ul>
          </div>

          <div>
            <h4 className="font-semibold text-slate-200 uppercase tracking-wider mb-3 text-[11px]">
              Developer Resources
            </h4>
            <ul className="space-y-2">
              <li>
                <a
                  href="http://localhost:8080/swagger-ui/index.html"
                  target="_blank"
                  rel="noreferrer"
                  className="hover:text-blue-400 transition-colors"
                >
                  Interactive Swagger UI
                </a>
              </li>
              <li>
                <a
                  href="http://localhost:8080/v3/api-docs"
                  target="_blank"
                  rel="noreferrer"
                  className="hover:text-blue-400 transition-colors"
                >
                  OpenAPI 3.0 Spec JSON
                </a>
              </li>
              <li>
                <a
                  href="http://localhost:8080/actuator/health"
                  target="_blank"
                  rel="noreferrer"
                  className="hover:text-emerald-400 transition-colors"
                >
                  Backend Actuator Health
                </a>
              </li>
            </ul>
          </div>
        </div>

        <div className="border-t border-slate-800/80 mt-8 pt-6 flex flex-col sm:flex-row items-center justify-between text-slate-500 text-[11px]">
          <p>© {new Date().getFullYear()} UMD ID. All rights reserved. Built for high-assurance identity security.</p>
          <div className="flex gap-4 mt-2 sm:mt-0">
            <span>Uzbekistan (Tashkent)</span>
            <span>•</span>
            <span>Version 1.0.0</span>
          </div>
        </div>
      </div>
    </footer>
  );
}
