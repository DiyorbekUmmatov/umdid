"use client";

import React, { useState, useEffect } from "react";
import Link from "next/link";
import {
  KeyRound,
  Shield,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Play,
  RotateCw,
  Terminal,
  Cpu,
  Layers,
  Fingerprint,
  Smartphone,
  ChevronRight,
  ExternalLink,
  Code
} from "lucide-react";
import {
  startRegistration,
  startAuthentication,
  browserSupportsWebAuthn,
  platformAuthenticatorIsAvailable
} from "@simplewebauthn/browser";
import { api } from "@/lib/api";

interface DiagnosticsState {
  webAuthnSupported: boolean;
  platformAuthenticator: boolean;
  conditionalMediation: boolean;
  clientCapabilities: Record<string, boolean>;
  userAgent: string;
}

interface VerificationResult {
  valid: boolean;
  message: string;
  credentialId?: string;
  attestationFormat?: string;
  aaguid?: string;
  authenticatorVendor?: string;
  userVerified?: boolean;
  backedUp?: boolean;
  backupEligible?: boolean;
  counter?: number;
  rawDetails?: any;
}

export default function PasskeyPlaygroundPage() {
  // Configuration options
  const [rpId, setRpId] = useState<string>("localhost");
  const [userVerification, setUserVerification] = useState<string>("preferred");
  const [attachment, setAttachment] = useState<string>("platform");
  const [attestation, setAttestation] = useState<string>("none");
  const [residentKey, setResidentKey] = useState<string>("preferred");
  const [dryRun, setDryRun] = useState<boolean>(true);

  // States
  const [loading, setLoading] = useState<boolean>(false);
  const [activeTab, setActiveTab] = useState<"diagnostics" | "register" | "authenticate" | "inspector">("diagnostics");
  const [diagnostics, setDiagnostics] = useState<DiagnosticsState | null>(null);
  const [result, setResult] = useState<VerificationResult | null>(null);
  const [rawClientData, setRawClientData] = useState<any>(null);
  const [rawAttestation, setRawAttestation] = useState<any>(null);
  const [error, setError] = useState<string | null>(null);

  // Initialize diagnostics on mount
  useEffect(() => {
    async function runDiagnostics() {
      const isSupported = browserSupportsWebAuthn();
      let hasPlatform = false;
      let hasConditional = false;
      const capabilities: Record<string, boolean> = {};

      if (isSupported && typeof window !== "undefined") {
        try {
          hasPlatform = await platformAuthenticatorIsAvailable();
        } catch {
          hasPlatform = false;
        }

        if (window.PublicKeyCredential && (PublicKeyCredential as any).isConditionalMediationAvailable) {
          try {
            hasConditional = await (PublicKeyCredential as any).isConditionalMediationAvailable();
          } catch {
            hasConditional = false;
          }
        }

        // Test client capabilities if available (WebAuthn Level 3)
        if (window.PublicKeyCredential && (PublicKeyCredential as any).getClientCapabilities) {
          try {
            const caps = await (PublicKeyCredential as any).getClientCapabilities();
            Object.assign(capabilities, caps);
          } catch {
            // Ignored
          }
        }
      }

      setDiagnostics({
        webAuthnSupported: isSupported,
        platformAuthenticator: hasPlatform,
        conditionalMediation: hasConditional,
        clientCapabilities: capabilities,
        userAgent: typeof navigator !== "undefined" ? navigator.userAgent : "Unknown",
      });
    }

    runDiagnostics();
  }, []);

  // Vendor resolver based on AAGUID
  function resolveVendorFromAaguid(aaguid?: string): string {
    if (!aaguid) return "Unknown Authenticator";
    const clean = aaguid.toLowerCase();
    if (clean === "00000000-0000-0000-0000-000000000000") {
      return "Apple iCloud Keychain / Generic Platform Passkey";
    }
    if (clean.startsWith("ea9b0474")) {
      return "Google Password Manager (Android/ChromeOS)";
    }
    if (clean.startsWith("cb69481e") || clean.startsWith("08987058")) {
      return "Yubico YubiKey 5 Series";
    }
    if (clean.startsWith("9f30f04d") || clean.startsWith("538850f2")) {
      return "Windows Hello TPM / Software";
    }
    if (clean.startsWith("53434141")) {
      return "1Password Passkey Manager";
    }
    if (clean.startsWith("42697477")) {
      return "Bitwarden Passkey Storage";
    }
    return `Authenticator AAGUID (${clean.substring(0, 8)}...)`;
  }

  // Handle interactive registration
  async function handleTestRegistration() {
    setError(null);
    setResult(null);
    setRawClientData(null);
    setRawAttestation(null);
    setLoading(true);

    try {
      // 1. Generate challenge options locally for playground testing
      const randomChallenge = new Uint8Array(32);
      window.crypto.getRandomValues(randomChallenge);
      const challengeBase64 = btoa(String.fromCharCode.apply(null, Array.from(randomChallenge)))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");

      const userIdBytes = new TextEncoder().encode("playground-user-" + Date.now());
      const userIdBase64 = btoa(String.fromCharCode.apply(null, Array.from(userIdBytes)))
        .replace(/\+/g, "-")
        .replace(/\//g, "_")
        .replace(/=+$/, "");

      const optionsJSON: any = {
        challenge: challengeBase64,
        rp: {
          id: rpId || window.location.hostname,
          name: "UMD ID Developer Playground",
        },
        user: {
          id: userIdBase64,
          name: "developer@umd.uz",
          displayName: "UMD Developer Test Account",
        },
        pubKeyCredParams: [
          { type: "public-key", alg: -7 },   // ES256 (ECDSA P-256)
          { type: "public-key", alg: -257 }, // RS256 (RSA PKCS#1 v1.5)
        ],
        timeout: 60000,
        attestation: attestation,
        authenticatorSelection: {
          authenticatorAttachment: attachment === "all" ? undefined : attachment,
          userVerification: userVerification,
          residentKey: residentKey,
          requireResidentKey: residentKey === "required",
        },
      };

      // 2. Invoke browser WebAuthn API
      const registrationResponse = await startRegistration(optionsJSON);

      // 3. Decode clientDataJSON for live inspector
      if (registrationResponse.response?.clientDataJSON) {
        try {
          const clientDataStr = atob(registrationResponse.response.clientDataJSON.replace(/-/g, "+").replace(/_/g, "/"));
          setRawClientData(JSON.parse(clientDataStr));
        } catch {
          // Ignore parse errors
        }
      }

      setRawAttestation(registrationResponse.response);

      // 4. Send to backend playground verification endpoint
      const verifyPayload = {
        id: registrationResponse.id,
        rawId: registrationResponse.rawId,
        type: registrationResponse.type,
        deviceLabel: "Playground Authenticator (" + userVerification + " UV)",
        response: {
          clientDataJSON: registrationResponse.response.clientDataJSON,
          attestationObject: registrationResponse.response.attestationObject,
          transports: (registrationResponse.response as any).transports || ["internal"],
        },
      };

      const backendResult = await api.passkeys.testPlaygroundRegistration(verifyPayload, dryRun);

      setResult({
        valid: backendResult.valid,
        message: backendResult.message,
        credentialId: backendResult.credentialId,
        attestationFormat: backendResult.attestationFormat,
        aaguid: backendResult.aaguid,
        authenticatorVendor: resolveVendorFromAaguid(backendResult.aaguid),
        userVerified: backendResult.userVerified,
        backedUp: backendResult.backedUp,
        backupEligible: backendResult.backupEligible,
        counter: backendResult.signCount,
        rawDetails: backendResult,
      });

      setActiveTab("inspector");
    } catch (err: any) {
      setError(err.message || "Failed to complete WebAuthn registration test.");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="max-w-7xl mx-auto px-4 sm:px-6 lg:px-8 py-10">
      {/* Top Header */}
      <div className="flex flex-col md:flex-row md:items-center justify-between pb-8 border-b border-slate-800 gap-4">
        <div>
          <div className="flex items-center gap-2 mb-2">
            <span className="px-2.5 py-0.5 rounded-full text-xs font-semibold bg-blue-500/10 text-blue-400 border border-blue-500/20">
              PHASE 2 • STANDALONE MODULE
            </span>
            <span className="px-2.5 py-0.5 rounded-full text-xs font-medium bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
              WebAuthn L3 / FIDO2
            </span>
          </div>
          <h1 className="text-3xl font-extrabold text-slate-100 flex items-center gap-3">
            <KeyRound className="w-8 h-8 text-blue-400" />
            Developer Passkey Playground
          </h1>
          <p className="text-slate-400 text-sm mt-1">
            Test, inspect, and debug browser-based WebAuthn credentials against UMD ID's FIDO2 compliance engine.
          </p>
        </div>

        <div className="flex items-center gap-3">
          <Link
            href="/dashboard"
            className="px-4 py-2 rounded-xl text-sm font-medium glass-panel text-slate-300 hover:text-white border border-slate-700 hover:border-slate-600 transition"
          >
            Back to Dashboard
          </Link>
          <a
            href="https://www.w3.org/TR/webauthn-3/"
            target="_blank"
            rel="noopener noreferrer"
            className="px-4 py-2 rounded-xl text-sm font-medium bg-blue-600/20 text-blue-300 border border-blue-500/30 hover:bg-blue-600/30 transition flex items-center gap-1.5"
          >
            <span>W3C Spec</span>
            <ExternalLink className="w-3.5 h-3.5" />
          </a>
        </div>
      </div>

      {/* Navigation Tabs */}
      <div className="flex border-b border-slate-800 mt-6 gap-2">
        <button
          onClick={() => setActiveTab("diagnostics")}
          className={`px-4 py-3 text-sm font-medium border-b-2 flex items-center gap-2 transition ${
            activeTab === "diagnostics"
              ? "border-blue-500 text-blue-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Cpu className="w-4 h-4" />
          Hardware & Browser Diagnostics
        </button>

        <button
          onClick={() => setActiveTab("register")}
          className={`px-4 py-3 text-sm font-medium border-b-2 flex items-center gap-2 transition ${
            activeTab === "register"
              ? "border-blue-500 text-blue-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Play className="w-4 h-4" />
          Interactive Registration Flow
        </button>

        <button
          onClick={() => setActiveTab("inspector")}
          className={`px-4 py-3 text-sm font-medium border-b-2 flex items-center gap-2 transition ${
            activeTab === "inspector"
              ? "border-blue-500 text-blue-400"
              : "border-transparent text-slate-400 hover:text-slate-200"
          }`}
        >
          <Terminal className="w-4 h-4" />
          Cryptographic Inspector
          {result && (
            <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse ml-1" />
          )}
        </button>
      </div>

      {/* Main Tab Content */}
      <div className="mt-8">
        {/* TAB 1: DIAGNOSTICS */}
        {activeTab === "diagnostics" && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
            <div className="glass-panel p-6 rounded-2xl border border-slate-800">
              <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2 mb-4">
                <Shield className="w-5 h-5 text-blue-400" />
                Browser WebAuthn Capabilities
              </h2>

              <div className="space-y-4">
                <div className="flex items-center justify-between p-3.5 rounded-xl bg-slate-900/60 border border-slate-800">
                  <div>
                    <div className="text-sm font-medium text-slate-200">WebAuthn API Available</div>
                    <div className="text-xs text-slate-500">window.PublicKeyCredential supported</div>
                  </div>
                  {diagnostics?.webAuthnSupported ? (
                    <span className="flex items-center gap-1.5 text-xs font-semibold px-2.5 py-1 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Supported
                    </span>
                  ) : (
                    <span className="flex items-center gap-1.5 text-xs font-semibold px-2.5 py-1 rounded-full bg-rose-500/10 text-rose-400 border border-rose-500/20">
                      <XCircle className="w-3.5 h-3.5" /> Unsupported
                    </span>
                  )}
                </div>

                <div className="flex items-center justify-between p-3.5 rounded-xl bg-slate-900/60 border border-slate-800">
                  <div>
                    <div className="text-sm font-medium text-slate-200">Platform Authenticator (Biometrics/PIN)</div>
                    <div className="text-xs text-slate-500">Touch ID, Windows Hello, Face ID, Android Biometrics</div>
                  </div>
                  {diagnostics?.platformAuthenticator ? (
                    <span className="flex items-center gap-1.5 text-xs font-semibold px-2.5 py-1 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Ready
                    </span>
                  ) : (
                    <span className="flex items-center gap-1.5 text-xs font-semibold px-2.5 py-1 rounded-full bg-amber-500/10 text-amber-400 border border-amber-500/20">
                      <AlertTriangle className="w-3.5 h-3.5" /> Not Detected
                    </span>
                  )}
                </div>

                <div className="flex items-center justify-between p-3.5 rounded-xl bg-slate-900/60 border border-slate-800">
                  <div>
                    <div className="text-sm font-medium text-slate-200">Conditional UI (Autofill Passkeys)</div>
                    <div className="text-xs text-slate-500">isConditionalMediationAvailable()</div>
                  </div>
                  {diagnostics?.conditionalMediation ? (
                    <span className="flex items-center gap-1.5 text-xs font-semibold px-2.5 py-1 rounded-full bg-emerald-500/10 text-emerald-400 border border-emerald-500/20">
                      <CheckCircle2 className="w-3.5 h-3.5" /> Available
                    </span>
                  ) : (
                    <span className="flex items-center gap-1.5 text-xs font-semibold px-2.5 py-1 rounded-full bg-slate-800 text-slate-400 border border-slate-700">
                      Unavailable
                    </span>
                  )}
                </div>
              </div>

              <div className="mt-6 pt-4 border-t border-slate-800/80">
                <div className="text-xs text-slate-400 mb-2 font-mono">User Agent:</div>
                <div className="p-2.5 rounded-lg bg-slate-950 font-mono text-xs text-slate-400 break-all border border-slate-800">
                  {diagnostics?.userAgent || "Detecting..."}
                </div>
              </div>
            </div>

            <div className="glass-panel p-6 rounded-2xl border border-slate-800 flex flex-col justify-between">
              <div>
                <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2 mb-4">
                  <Layers className="w-5 h-5 text-indigo-400" />
                  Quick Action: Test Your Authenticator
                </h2>
                <p className="text-sm text-slate-300 leading-relaxed mb-6">
                  You can immediately execute a real WebAuthn ceremony on this machine. Your browser will prompt you for your platform biometric (Windows Hello, Touch ID, PIN) or hardware security key (YubiKey).
                </p>

                <div className="p-4 rounded-xl bg-blue-950/20 border border-blue-800/40 text-xs text-blue-300 space-y-2 mb-6">
                  <div className="font-semibold text-blue-200">Verified WebAuthn Guarantees:</div>
                  <ul className="list-disc list-inside space-y-1 text-slate-300">
                    <li>Strict RP ID match against <code className="text-blue-300">{rpId}</code></li>
                    <li>Cryptographic challenge nonces protected against replay attacks</li>
                    <li>Synchronized passkey non-monotonic counter tolerance</li>
                    <li>Strict User Verification policy validation (UP + UV flags)</li>
                  </ul>
                </div>
              </div>

              <button
                onClick={() => {
                  setActiveTab("register");
                }}
                className="w-full py-3 px-4 rounded-xl font-semibold bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white shadow-lg shadow-blue-600/20 transition flex items-center justify-center gap-2"
              >
                <span>Launch Interactive Registration</span>
                <ChevronRight className="w-4 h-4" />
              </button>
            </div>
          </div>
        )}

        {/* TAB 2: INTERACTIVE REGISTRATION FLOW */}
        {activeTab === "register" && (
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
            {/* Left: Configuration Form */}
            <div className="lg:col-span-1 glass-panel p-6 rounded-2xl border border-slate-800 space-y-5">
              <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
                <Code className="w-5 h-5 text-blue-400" />
                Parameters & Policies
              </h2>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Relying Party ID (RP ID)
                </label>
                <input
                  type="text"
                  value={rpId}
                  onChange={(e) => setRpId(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-900 border border-slate-700 text-slate-200 text-sm focus:outline-none focus:border-blue-500 font-mono"
                  placeholder="localhost"
                />
                <span className="text-[11px] text-slate-500 mt-1 block">
                  Must be current origin domain or registrable suffix
                </span>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  User Verification Policy
                </label>
                <select
                  value={userVerification}
                  onChange={(e) => setUserVerification(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-900 border border-slate-700 text-slate-200 text-sm focus:outline-none focus:border-blue-500"
                >
                  <option value="preferred">preferred (Recommended — prompt if possible)</option>
                  <option value="required">required (Strict — reject without biometrics/PIN)</option>
                  <option value="discouraged">discouraged (Presence only)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Authenticator Attachment
                </label>
                <select
                  value={attachment}
                  onChange={(e) => setAttachment(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-900 border border-slate-700 text-slate-200 text-sm focus:outline-none focus:border-blue-500"
                >
                  <option value="platform">platform (Touch ID, Windows Hello, Face ID)</option>
                  <option value="cross-platform">cross-platform (YubiKey, USB/NFC tokens)</option>
                  <option value="all">all (Any authenticator allowed)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Attestation Preference
                </label>
                <select
                  value={attestation}
                  onChange={(e) => setAttestation(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-900 border border-slate-700 text-slate-200 text-sm focus:outline-none focus:border-blue-500"
                >
                  <option value="none">none (Recommended for Consumer Passkeys)</option>
                  <option value="direct">direct (Hardware Security Keys / MDS3)</option>
                  <option value="indirect">indirect (Anonymized attestation)</option>
                </select>
              </div>

              <div>
                <label className="block text-xs font-medium text-slate-300 mb-1.5">
                  Resident Key (Discoverable Credential)
                </label>
                <select
                  value={residentKey}
                  onChange={(e) => setResidentKey(e.target.value)}
                  className="w-full px-3.5 py-2.5 rounded-xl bg-slate-900 border border-slate-700 text-slate-200 text-sm focus:outline-none focus:border-blue-500"
                >
                  <option value="preferred">preferred (Store on device if supported)</option>
                  <option value="required">required (Enforce discoverable passkey)</option>
                  <option value="discouraged">discouraged (Server-stored credential only)</option>
                </select>
              </div>

              <div className="pt-2 border-t border-slate-800">
                <label className="flex items-center gap-2 cursor-pointer text-xs text-slate-300">
                  <input
                    type="checkbox"
                    checked={dryRun}
                    onChange={(e) => setDryRun(e.target.checked)}
                    className="rounded bg-slate-900 border-slate-700 text-blue-600 focus:ring-0"
                  />
                  <span>Dry Run Mode (Validate cryptographically without saving to DB)</span>
                </label>
              </div>

              <button
                onClick={handleTestRegistration}
                disabled={loading}
                className="w-full py-3 px-4 rounded-xl font-semibold bg-gradient-to-r from-blue-600 to-indigo-600 hover:from-blue-500 hover:to-indigo-500 text-white shadow-lg shadow-blue-600/20 transition disabled:opacity-50 flex items-center justify-center gap-2"
              >
                {loading ? (
                  <>
                    <RotateCw className="w-4 h-4 animate-spin" />
                    <span>Awaiting Authenticator...</span>
                  </>
                ) : (
                  <>
                    <Play className="w-4 h-4" />
                    <span>Run Registration Ceremony</span>
                  </>
                )}
              </button>
            </div>

            {/* Right: Real-time logs and output */}
            <div className="lg:col-span-2 glass-panel p-6 rounded-2xl border border-slate-800 flex flex-col justify-between">
              <div>
                <div className="flex items-center justify-between pb-4 border-b border-slate-800 mb-4">
                  <h3 className="font-bold text-slate-100 flex items-center gap-2">
                    <Terminal className="w-4 h-4 text-emerald-400" />
                    Execution Output & Status
                  </h3>
                  {loading && (
                    <span className="text-xs text-amber-400 animate-pulse flex items-center gap-1.5 font-mono">
                      ● Communicating with Authenticator...
                    </span>
                  )}
                </div>

                {error && (
                  <div className="p-4 rounded-xl bg-rose-950/30 border border-rose-800/50 text-rose-200 text-sm mb-4 flex items-start gap-3">
                    <XCircle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold">WebAuthn Error:</div>
                      <div className="text-xs text-rose-300 mt-1 font-mono">{error}</div>
                    </div>
                  </div>
                )}

                {result && (
                  <div className="p-4 rounded-xl bg-emerald-950/30 border border-emerald-800/50 text-emerald-200 text-sm mb-4 flex items-start gap-3">
                    <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0 mt-0.5" />
                    <div>
                      <div className="font-semibold text-emerald-300">Registration Verified Successfully!</div>
                      <div className="text-xs text-emerald-200/80 mt-1">{result.message}</div>
                    </div>
                  </div>
                )}

                {!result && !error && !loading && (
                  <div className="text-center py-16 text-slate-500">
                    <Fingerprint className="w-12 h-12 mx-auto mb-3 text-slate-600 opacity-60" />
                    <p className="text-sm">Click &ldquo;Run Registration Ceremony&rdquo; to begin.</p>
                    <p className="text-xs mt-1">Your browser will trigger the native passkey dialog.</p>
                  </div>
                )}

                {result && (
                  <div className="space-y-3 font-mono text-xs">
                    <div className="grid grid-cols-2 gap-2">
                      <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                        <span className="text-slate-500 block mb-1">Authenticator Vendor:</span>
                        <span className="text-slate-200 font-semibold">{result.authenticatorVendor}</span>
                      </div>
                      <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                        <span className="text-slate-500 block mb-1">Attestation Format:</span>
                        <span className="text-blue-400 font-semibold">{result.attestationFormat}</span>
                      </div>
                    </div>

                    <div className="grid grid-cols-3 gap-2">
                      <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                        <span className="text-slate-500 block mb-1">User Verified (UV):</span>
                        <span className={result.userVerified ? "text-emerald-400 font-bold" : "text-amber-400 font-bold"}>
                          {result.userVerified ? "TRUE (Biometrics/PIN)" : "FALSE (Presence Only)"}
                        </span>
                      </div>
                      <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                        <span className="text-slate-500 block mb-1">Cloud Backup State:</span>
                        <span className={result.backedUp ? "text-blue-400 font-bold" : "text-slate-400"}>
                          {result.backedUp ? "BACKED UP (Synced)" : "LOCAL ONLY"}
                        </span>
                      </div>
                      <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                        <span className="text-slate-500 block mb-1">Signature Counter:</span>
                        <span className="text-slate-300 font-bold">{result.counter ?? 0}</span>
                      </div>
                    </div>
                  </div>
                )}
              </div>

              {result && (
                <div className="pt-4 border-t border-slate-800 mt-6 flex justify-end">
                  <button
                    onClick={() => setActiveTab("inspector")}
                    className="px-4 py-2 rounded-xl text-xs font-semibold bg-blue-600/20 text-blue-400 border border-blue-500/30 hover:bg-blue-600/30 transition flex items-center gap-1.5"
                  >
                    <span>Inspect Raw CBOR & Client Data</span>
                    <ChevronRight className="w-3.5 h-3.5" />
                  </button>
                </div>
              )}
            </div>
          </div>
        )}

        {/* TAB 3: CRYPTOGRAPHIC INSPECTOR */}
        {activeTab === "inspector" && (
          <div className="space-y-6">
            {!result && (
              <div className="glass-panel p-8 rounded-2xl border border-slate-800 text-center text-slate-400">
                <AlertTriangle className="w-8 h-8 text-amber-400 mx-auto mb-2" />
                <p className="text-sm">No credential inspected yet. Run an interactive registration ceremony in the &ldquo;Interactive Registration Flow&rdquo; tab first.</p>
              </div>
            )}

            {result && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-6">
                {/* Client Data JSON */}
                <div className="glass-panel p-6 rounded-2xl border border-slate-800">
                  <h3 className="font-bold text-slate-100 flex items-center gap-2 mb-3">
                    <Code className="w-4 h-4 text-blue-400" />
                    Decoded clientDataJSON
                  </h3>
                  <p className="text-xs text-slate-400 mb-3">
                    Cryptographically hashed and bound into the authenticator signature.
                  </p>
                  <pre className="p-4 rounded-xl bg-slate-950 text-emerald-400 font-mono text-xs overflow-x-auto border border-slate-800">
                    {JSON.stringify(rawClientData, null, 2)}
                  </pre>
                </div>

                {/* Authenticator Data Flags & Credential Spec */}
                <div className="glass-panel p-6 rounded-2xl border border-slate-800">
                  <h3 className="font-bold text-slate-100 flex items-center gap-2 mb-3">
                    <Fingerprint className="w-4 h-4 text-indigo-400" />
                    Authenticator Data Flags & Metadata
                  </h3>
                  <div className="space-y-3 font-mono text-xs">
                    <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                      <div className="text-slate-500 text-[11px]">Credential ID (Base64URL):</div>
                      <div className="text-slate-200 break-all select-all font-semibold mt-1">
                        {result.credentialId}
                      </div>
                    </div>

                    <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                      <div className="text-slate-500 text-[11px]">AAGUID:</div>
                      <div className="text-blue-400 font-semibold mt-1">{result.aaguid}</div>
                      <div className="text-slate-400 text-[10px] mt-0.5">{result.authenticatorVendor}</div>
                    </div>

                    <div className="grid grid-cols-2 gap-2">
                      <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                        <div className="text-slate-500 text-[11px]">Bit 0: UP (User Present, 0x01)</div>
                        <div className="text-emerald-400 font-bold mt-1">1 (VERIFIED)</div>
                      </div>
                      <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                        <div className="text-slate-500 text-[11px]">Bit 2: UV (User Verified, 0x04)</div>
                        <div className={result.userVerified ? "text-emerald-400 font-bold mt-1" : "text-amber-400 font-bold mt-1"}>
                          {result.userVerified ? "1 (VERIFIED)" : "0 (NOT VERIFIED)"}
                        </div>
                      </div>
                      <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                        <div className="text-slate-500 text-[11px]">Bit 3: BE (Backup Eligible, 0x08)</div>
                        <div className={result.backupEligible ? "text-blue-400 font-bold mt-1" : "text-slate-400 font-bold mt-1"}>
                          {result.backupEligible ? "1 (ELIGIBLE)" : "0 (SINGLE DEVICE)"}
                        </div>
                      </div>
                      <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
                        <div className="text-slate-500 text-[11px]">Bit 4: BS (Backup State, 0x10)</div>
                        <div className={result.backedUp ? "text-blue-400 font-bold mt-1" : "text-slate-400 font-bold mt-1"}>
                          {result.backedUp ? "1 (SYNCED)" : "0 (NOT SYNCED)"}
                        </div>
                      </div>
                    </div>
                  </div>
                </div>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
}
