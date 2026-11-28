"use client";

import React, { useEffect, useState } from "react";
import Link from "next/link";
import { ScanFace, ShieldAlert, CheckCircle2, AlertCircle, Trash2, Camera, Lock, RefreshCw, Cpu } from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { api } from "@/lib/api";
import { FaceCameraScanner } from "@/components/FaceCameraScanner";
import type { ActiveGesturePayloadDto } from "@/lib/faceRecognition";

export default function SetupFacePage() {
  const { t } = useTranslation();

  const [status, setStatus] = useState<any>(null);
  const [consentGranted, setConsentGranted] = useState(true);
  const [enrollChallenge, setEnrollChallenge] = useState<string | null>(null);
  const [enrollGestures, setEnrollGestures] = useState<string[]>(["BLINK", "TURN_LEFT"]);
  const [enrolling, setEnrolling] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  useEffect(() => {
    loadFaceStatus();
  }, []);

  const loadFaceStatus = async () => {
    try {
      setLoading(true);
      const s = await api.face.getStatus();
      setStatus(s);
    } catch {
      // not enrolled
    } finally {
      setLoading(false);
    }
  };

  const handleStartEnrollment = async () => {
    if (!consentGranted) {
      setError("Explicit consent is required to process biometric data.");
      return;
    }
    setError(null);
    setSuccess(null);
    setLoading(true);

    try {
      const resp = await api.face.startEnrollment("v1.0", true);
      setEnrollChallenge(resp.challenge);
      if (Array.isArray(resp.requiredGestures) && resp.requiredGestures.length > 0) {
        setEnrollGestures(resp.requiredGestures);
      }
      setEnrolling(true);
    } catch (err: any) {
      setError(err.message || "Failed to start face enrollment session.");
    } finally {
      setLoading(false);
    }
  };

  const handleFaceCaptured = async (data: {
    templateVector: number[];
    livenessPassed: boolean;
    qualityScore: number;
    activeGesturePayload?: ActiveGesturePayloadDto;
  }) => {
    if (!enrollChallenge) return;
    setLoading(true);
    setError(null);

    try {
      await api.face.completeEnrollment({
        challenge: enrollChallenge,
        templateVector: data.templateVector,
        livenessPassed: data.livenessPassed,
        qualityScore: data.qualityScore,
        policyVersion: "v1.0",
        activeGesturePayload: data.activeGesturePayload,
      });

      setSuccess("Face template successfully computed, encrypted with AES-256-GCM, and enrolled!");
      setEnrolling(false);
      await loadFaceStatus();
    } catch (err: any) {
      setError(err.message || "Enrollment rejected by biometric engine.");
      setEnrolling(false);
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteProfile = async () => {
    if (!confirm("Are you sure you want to permanently delete your biometric face template?")) return;
    try {
      await api.face.deleteProfile();
      setSuccess("Biometric template sanitized and deleted.");
      await loadFaceStatus();
    } catch (err: any) {
      setError(err.message || "Failed to delete biometric profile.");
    }
  };

  return (
    <div className="max-w-4xl mx-auto px-4 py-10 w-full space-y-8">
      {/* Page Header */}
      <div>
        <div className="flex items-center gap-2 text-xs font-mono uppercase text-purple-400 font-semibold mb-1">
          <ScanFace className="w-4 h-4" />
          <span>Independent Biometric Recognition</span>
        </div>
        <h1 className="text-3xl font-extrabold text-white">{t("face.title")}</h1>
        <p className="text-sm text-slate-400 mt-1">{t("face.subtitle")}</p>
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

      {/* Current Face Profile Status Card */}
      <div className="glass-panel p-6 rounded-2xl flex flex-col sm:flex-row items-start sm:items-center justify-between gap-4 border border-slate-700/80">
        <div className="flex items-center gap-4">
          <div className="w-12 h-12 rounded-2xl bg-purple-600/20 border border-purple-500/30 flex items-center justify-center text-purple-400">
            <ScanFace className="w-6 h-6" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h4 className="text-base font-bold text-white">Enrolled Face Status</h4>
              <span className={`px-2 py-0.5 rounded text-[11px] font-semibold ${status?.enrolled ? "bg-emerald-500/20 text-emerald-400" : "bg-slate-700 text-slate-300"}`}>
                {status?.enrolled ? "Enrolled & Active" : "Not Enrolled"}
              </span>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Engine Mode: <strong className="text-purple-300 font-mono">{status?.engineMode || "LOCAL_ENGINE"}</strong> • Model: <strong className="font-mono text-slate-300">{status?.modelVersion || "v1.2-facenet-512"}</strong>
            </p>
          </div>
        </div>

        {status?.enrolled && (
          <button
            onClick={handleDeleteProfile}
            className="px-3.5 py-2 rounded-xl text-xs font-semibold bg-red-500/15 hover:bg-red-500/25 border border-red-500/30 text-red-400 transition-colors flex items-center gap-1.5"
          >
            <Trash2 className="w-3.5 h-3.5" />
            <span>{t("face.deleteProfile")}</span>
          </button>
        )}
      </div>

      {/* Enrollment Scanner Section */}
      {!enrolling ? (
        <div className="glass-panel-glow p-8 rounded-3xl space-y-6">
          <div className="space-y-2">
            <h3 className="text-xl font-bold text-white flex items-center gap-2">
              <Camera className="w-5 h-5 text-purple-400" />
              <span>{t("face.startEnrollment")}</span>
            </h3>
            <p className="text-xs text-slate-300 leading-relaxed max-w-2xl">
              When enrollment begins, your camera will activate to extract facial landmarks and verify genuine liveness. Raw face photographs are never permanently stored.
            </p>
          </div>

          {/* Privacy Consent Box */}
          <div className="p-4 rounded-xl bg-navy-900 border border-slate-700/80 space-y-2 text-xs">
            <label className="flex items-start gap-2.5 cursor-pointer">
              <input
                type="checkbox"
                checked={consentGranted}
                onChange={(e) => setConsentGranted(e.target.checked)}
                className="mt-0.5 rounded border-slate-700 text-purple-600 focus:ring-purple-500"
              />
              <span className="text-slate-200">
                I give explicit consent for UMD ID to process encrypted facial feature vectors in accordance with GDPR biometric regulations (Policy v1.0).
              </span>
            </label>
          </div>

          <button
            onClick={handleStartEnrollment}
            disabled={loading || !consentGranted}
            className="px-6 py-3 rounded-xl font-semibold bg-gradient-to-r from-purple-700 via-indigo-700 to-purple-800 hover:from-purple-600 hover:to-indigo-600 text-white text-sm shadow-xl shadow-purple-600/25 transition-all flex items-center justify-center gap-2 disabled:opacity-50"
          >
            {loading && <RefreshCw className="w-4 h-4 animate-spin" />}
            <ScanFace className="w-4 h-4" />
            <span>Open Biometric Camera</span>
          </button>
        </div>
      ) : (
        <div className="glass-panel-glow p-8 rounded-3xl flex flex-col items-center space-y-6">
          <div className="text-center">
            <h3 className="text-lg font-bold text-white">Live Camera Enrollment</h3>
            <p className="text-xs text-slate-400 mt-1">{t("face.cameraPrompt")}</p>
          </div>

          <FaceCameraScanner
            mode="enroll"
            requiredGestures={enrollGestures}
            onCapture={handleFaceCaptured}
            isLoading={loading}
          />

          <button
            onClick={() => setEnrolling(false)}
            className="px-4 py-2 rounded-xl text-xs text-slate-400 hover:text-white hover:bg-slate-800 transition-colors"
          >
            Cancel Enrollment
          </button>
        </div>
      )}
    </div>
  );
}
