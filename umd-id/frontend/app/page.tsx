"use client";

import React from "react";
import Link from "next/link";
import { ShieldCheck, Fingerprint, ScanFace, Lock, KeyRound, Cpu, CheckCircle2, ArrowRight, Zap, Database } from "lucide-react";
import { useTranslation } from "@/lib/i18n";

export default function LandingPage() {
  const { t } = useTranslation();

  return (
    <div className="flex flex-col items-center overflow-hidden">
      {/* Hero Section */}
      <section className="relative w-full max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 pt-20 pb-24 text-center flex flex-col items-center">
        {/* Ambient Glows */}
        <div className="absolute top-1/4 left-1/2 -translate-x-1/2 w-96 h-96 bg-blue-600/15 rounded-full blur-[120px] pointer-events-none" />
        <div className="absolute top-1/3 left-1/3 w-80 h-80 bg-purple-600/15 rounded-full blur-[140px] pointer-events-none" />

        {/* Security Badge Pill */}
        <div className="inline-flex items-center gap-2 px-3.5 py-1.5 rounded-full bg-slate-800/80 border border-slate-700/80 text-xs font-medium text-slate-300 mb-8 backdrop-blur-md">
          <span className="flex h-2 w-2 rounded-full bg-emerald-400 animate-pulse" />
          <span className="text-blue-400 font-semibold">UMD ID v1.0</span>
          <span>•</span>
          <span>FIDO2 Passkeys + Face Recognition</span>
        </div>

        {/* Hero Title */}
        <h1 className="text-4xl sm:text-6xl lg:text-7xl font-extrabold tracking-tight max-w-4xl text-slate-100 leading-[1.15] mb-6">
          Next-Generation{" "}
          <span className="bg-gradient-to-r from-blue-400 via-indigo-300 to-purple-400 bg-clip-text text-transparent">
            Biometric Identity
          </span>{" "}
          Platform
        </h1>

        <p className="text-slate-300 text-base sm:text-xl max-w-2xl leading-relaxed mb-10">
          Eliminate passwords forever. Authenticate users seamlessly with hardware-backed WebAuthn Passkeys and independent camera face recognition with active liveness defense.
        </p>

        {/* Call to action buttons */}
        <div className="flex flex-col sm:flex-row items-center gap-4 w-full sm:w-auto">
          <Link
            href="/register"
            className="w-full sm:w-auto px-8 py-3.5 rounded-xl font-semibold bg-gradient-to-r from-blue-600 via-indigo-600 to-blue-700 hover:from-blue-500 hover:to-indigo-500 text-white shadow-xl shadow-blue-600/25 transition-all duration-300 flex items-center justify-center gap-2 group"
          >
            <span>Get Started with UMD ID</span>
            <ArrowRight className="w-4 h-4 group-hover:translate-x-1 transition-transform" />
          </Link>
          <Link
            href="/login"
            className="w-full sm:w-auto px-8 py-3.5 rounded-xl font-semibold glass-panel hover:bg-slate-800/80 text-slate-200 border border-slate-700 transition-all flex items-center justify-center gap-2"
          >
            <span>Sign In to Dashboard</span>
          </Link>
        </div>

        {/* Key Features Grid */}
        <div id="features" className="w-full grid grid-cols-1 md:grid-cols-2 gap-6 mt-24 text-left">
          {/* Method 1: WebAuthn Passkeys */}
          <div className="glass-panel-glow p-8 rounded-3xl relative overflow-hidden group">
            <div className="w-12 h-12 rounded-2xl bg-blue-600/20 border border-blue-500/30 flex items-center justify-center mb-6 text-blue-400">
              <Fingerprint className="w-6 h-6" />
            </div>
            <div className="inline-block text-[11px] font-mono uppercase tracking-wider text-blue-400 font-semibold mb-2">
              Authentication Method 01
            </div>
            <h3 className="text-2xl font-bold text-white mb-3">FIDO2 / WebAuthn Passkeys</h3>
            <p className="text-slate-300 text-sm leading-relaxed mb-6">
              Cryptographically backed passwordless authentication using on-device biometric security (Face ID, Touch ID, Windows Hello, Android Biometrics) with public-key cryptography.
            </p>
            <ul className="space-y-2.5 text-xs text-slate-300 mb-6">
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>100% Phishing-resistant asymmetric keypair verification</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>Signature counter validation prevents replay attacks</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>Zero server biometric transmission (handled in device enclave)</span>
              </li>
            </ul>
            <Link
              href="/setup/passkey"
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-blue-400 hover:text-blue-300"
            >
              <span>Explore Passkey Configuration</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>

          {/* Method 2: Camera Face Recognition */}
          <div className="glass-panel-glow p-8 rounded-3xl relative overflow-hidden group">
            <div className="w-12 h-12 rounded-2xl bg-purple-600/20 border border-purple-500/30 flex items-center justify-center mb-6 text-purple-400">
              <ScanFace className="w-6 h-6" />
            </div>
            <div className="inline-block text-[11px] font-mono uppercase tracking-wider text-purple-400 font-semibold mb-2">
              Authentication Method 02
            </div>
            <h3 className="text-2xl font-bold text-white mb-3">Independent Camera Face Recognition</h3>
            <p className="text-slate-300 text-sm leading-relaxed mb-6">
              Standalone camera-driven facial feature vector verification with real-time liveness analysis. Stores zero raw photographs; templates are encrypted at rest with authenticated AES-256-GCM.
            </p>
            <ul className="space-y-2.5 text-xs text-slate-300 mb-6">
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>128-dimensional embedding vector cosine comparison</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>Active anti-spoofing motion differential liveness validation</span>
              </li>
              <li className="flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>Encryption key strictly stored outside PostgreSQL database</span>
              </li>
            </ul>
            <Link
              href="/setup/face"
              className="inline-flex items-center gap-1.5 text-xs font-semibold text-purple-400 hover:text-purple-300"
            >
              <span>Test Camera Biometrics</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </Link>
          </div>
        </div>

        {/* Security Architecture Highlights */}
        <div id="architecture" className="w-full mt-24 glass-panel p-8 sm:p-12 rounded-3xl text-left">
          <div className="flex items-center gap-2 text-xs font-mono uppercase text-blue-400 font-semibold tracking-wider mb-2">
            <Zap className="w-4 h-4" />
            <span>Architecture & Security Standards</span>
          </div>
          <h2 className="text-2xl sm:text-3xl font-extrabold text-white mb-8">
            Engineered for Zero-Trust Biometric Security
          </h2>

          <div className="grid grid-cols-1 sm:grid-cols-3 gap-8">
            <div className="space-y-2">
              <div className="text-blue-400 font-bold text-base flex items-center gap-2">
                <Lock className="w-4 h-4" />
                <span>AES-256-GCM Storage</span>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Biometric templates are encrypted using authenticated GCM mode with unique 12-byte initialization vectors and 128-bit authentication tags.
              </p>
            </div>

            <div className="space-y-2">
              <div className="text-indigo-400 font-bold text-base flex items-center gap-2">
                <KeyRound className="w-4 h-4" />
                <span>Single-Use Challenges</span>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Every WebAuthn and Face authentication interaction requires an expiring, cryptographically random single-use challenge token.
              </p>
            </div>

            <div className="space-y-2">
              <div className="text-purple-400 font-bold text-base flex items-center gap-2">
                <Database className="w-4 h-4" />
                <span>Privacy by Design</span>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Explicit consent records, model versioning, automatic rate-limiting, and one-click user biometric profile erasure satisfy GDPR standards.
              </p>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
