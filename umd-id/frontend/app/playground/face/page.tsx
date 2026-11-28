"use client";

import React, { useState, useEffect, useRef } from "react";
import Link from "next/link";
import {
  Camera,
  Shield,
  CheckCircle2,
  XCircle,
  AlertTriangle,
  Play,
  RotateCw,
  Trash2,
  Sliders,
  Eye,
  ScanFace,
  Lock,
  ChevronRight,
  Info,
  Check,
  Cpu,
  Layers
} from "lucide-react";
import { api } from "@/lib/api";
import { buildActiveGesturePayload } from "@/lib/faceRecognition";

interface FaceStatus {
  enrolled: boolean;
  modelVersion: string;
  engineMode: string;
  enrolledAt: string | null;
  qualityScore: number;
  livenessSupported: boolean;
  activePolicyVersion: string;
  sanitizedAt?: string | null;
  configuredThreshold: number;
  confidencePolicy: string;
  allowFaceStandalone: boolean;
}

interface VerificationEvaluation {
  verified: boolean;
  matchScore: number;
  thresholdApplied: number;
  confidenceLevel: string;
  decisionOutcome: string;
  livenessPassed: boolean;
  message: string;
}

interface RiskInspectEvaluation {
  verified: boolean;
  matchScore: number;
  thresholdApplied: number;
  confidenceLevel: string;
  decisionOutcome: string;
  livenessPassed: boolean;
  padStatus: string;
  calibratedPadProbability: number | null;
  opticalFlowScore: number | null;
  jointPosteriorProbability: number;
  mahalanobisDistance: number | null;
  reasonCode: string;
  missingSignalsObserved: boolean;
  outOfDistribution: boolean;
  allowFaceStandalone: boolean;
  calibrationOrigin: string;
  standaloneGateVerified: boolean;
  sessionIssued: boolean;
  advisoryOnly: boolean;
  message: string;
}

interface GateReadinessStatus {
  allowFaceStandalone: boolean;
  faceAntiSpoofingMode: string;
  padMinLivenessScore: number;
  padActionCount: number;
  faceConfidencePolicy: string;
  calibrationOrigin: string;
  trackBEnabled: boolean;
  statisticalGateVerified: boolean;
  statisticalGateComparisons: number | null;
  runtimeStandaloneEligible: boolean;
  requiredGestures: string[];
}

export default function FacePlaygroundPage() {
  const [activeTab, setActiveTab] = useState<"runner" | "enrollment" | "pipeline" | "privacy">("runner");
  const [cameraActive, setCameraActive] = useState<boolean>(false);
  const [status, setStatus] = useState<FaceStatus | null>(null);
  const [gateStatus, setGateStatus] = useState<GateReadinessStatus | null>(null);
  const [loading, setLoading] = useState<boolean>(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  // Configuration sliders
  const [threshold, setThreshold] = useState<number>(0.72);
  const [confidencePolicy, setConfidencePolicy] = useState<"STANDARD" | "HIGH_ASSURANCE">("STANDARD");
  const [simulateLiveness, setSimulateLiveness] = useState<boolean>(true);
  const [simulationMode, setSimulationMode] = useState<"GENUINE_HIGH" | "BORDERLINE" | "OOD_SPOOF" | "MISSING_ML">("GENUINE_HIGH");

  // Consent & Enrollment state
  const [consentGranted, setConsentGranted] = useState<boolean>(false);
  const [consentModalOpen, setConsentModalOpen] = useState<boolean>(false);
  const [enrollChallenge, setEnrollChallenge] = useState<string | null>(null);
  const [enrollGestures, setEnrollGestures] = useState<string[]>(["BLINK", "TURN_LEFT"]);
  const [enrollQuality, setEnrollQuality] = useState<number>(0.96);

  // Evaluation Inspector state
  const [evaluation, setEvaluation] = useState<VerificationEvaluation | null>(null);
  const [riskEvaluation, setRiskEvaluation] = useState<RiskInspectEvaluation | null>(null);

  const videoRef = useRef<HTMLVideoElement | null>(null);
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const streamRef = useRef<MediaStream | null>(null);

  // Load status on mount
  useEffect(() => {
    loadFaceStatus();
    return () => {
      stopCamera();
    };
  }, []);

  async function loadFaceStatus() {
    try {
      const resp = await api.face.getStatus();
      if (resp) {
        setStatus(resp);
        if (resp.configuredThreshold) {
          setThreshold(resp.configuredThreshold);
        }
        if (resp.confidencePolicy) {
          setConfidencePolicy(resp.confidencePolicy as any);
        }
      }
      try {
        const gs = await api.face.getPlaygroundGateStatus();
        if (gs) {
          setGateStatus(gs);
        }
      } catch {
        // Unauthenticated visitors may not have playground gate details yet
      }
    } catch (err: any) {
      console.warn("Could not load face status:", err);
    }
  }

  // Camera handling
  async function startCamera() {
    setError(null);
    try {
      if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) {
        const stream = await navigator.mediaDevices.getUserMedia({
          video: { width: { ideal: 640 }, height: { ideal: 480 }, facingMode: "user" },
          audio: false
        });
        streamRef.current = stream;
        if (videoRef.current) {
          videoRef.current.srcObject = stream;
          await videoRef.current.play();
        }
        setCameraActive(true);
        drawFaceOverlay();
      } else {
        setError("Camera access is not supported by your browser");
      }
    } catch (err: any) {
      setError("Camera permission denied or camera not found: " + (err.message || err));
      setCameraActive(false);
    }
  }

  function stopCamera() {
    if (streamRef.current) {
      streamRef.current.getTracks().forEach((track) => track.stop());
      streamRef.current = null;
    }
    if (videoRef.current) {
      videoRef.current.srcObject = null;
    }
    setCameraActive(false);
  }

  // Draw face oval and landmark guides on overlay canvas
  function drawFaceOverlay() {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext("2d");
    if (!ctx) return;

    ctx.clearRect(0, 0, canvas.width, canvas.height);

    // Oval Guide
    const centerX = canvas.width / 2;
    const centerY = canvas.height / 2;
    const radiusX = canvas.width * 0.22;
    const radiusY = canvas.height * 0.35;

    ctx.save();
    ctx.beginPath();
    ctx.ellipse(centerX, centerY, radiusX, radiusY, 0, 0, 2 * Math.PI);
    ctx.lineWidth = 3;
    ctx.strokeStyle = "#3b82f6";
    ctx.setLineDash([8, 6]);
    ctx.stroke();

    // 5 Facial Landmark Points (simulated aligned points)
    ctx.fillStyle = "#10b981";
    const landmarks = [
      { x: centerX - radiusX * 0.45, y: centerY - radiusY * 0.25 }, // left eye
      { x: centerX + radiusX * 0.45, y: centerY - radiusY * 0.25 }, // right eye
      { x: centerX, y: centerY + radiusY * 0.05 },                  // nose tip
      { x: centerX - radiusX * 0.35, y: centerY + radiusY * 0.45 }, // mouth left
      { x: centerX + radiusX * 0.35, y: centerY + radiusY * 0.45 }  // mouth right
    ];

    landmarks.forEach((pt) => {
      ctx.beginPath();
      ctx.arc(pt.x, pt.y, 4, 0, 2 * Math.PI);
      ctx.fill();
    });

    // Subtitle text
    ctx.font = "12px monospace";
    ctx.fillStyle = "#93c5fd";
    ctx.textAlign = "center";
    ctx.fillText("Landmark Alignment: 5-pt Affine Invariant", centerX, centerY + radiusY + 25);

    ctx.restore();
  }

  // Generate synthetic normalized 128-d vector for playground simulation
  function generatePlaygroundVector(seed: number = 0.1, noiseLevel: number = 0.02): number[] {
    const vec: number[] = [];
    let normSq = 0.0;
    for (let i = 0; i < 128; i++) {
      const val = Math.sin(i * seed) + (Math.random() * noiseLevel * 2 - noiseLevel);
      vec.push(val);
      normSq += val * val;
    }
    const norm = Math.sqrt(normSq);
    return vec.map((v) => v / norm);
  }

  // 1. Enrollment Flow
  async function handleStartEnrollment() {
    if (!consentGranted) {
      setConsentModalOpen(true);
      return;
    }
    setLoading(true);
    setError(null);
    setSuccess(null);
    try {
      const resp = await api.face.startEnrollment("v1.0", true);
      if (resp && resp.challenge) {
        setEnrollChallenge(resp.challenge);
        if (Array.isArray(resp.requiredGestures) && resp.requiredGestures.length > 0) {
          setEnrollGestures(resp.requiredGestures);
        }
        setSuccess("Enrollment session initialized. Challenge generated.");
      }
    } catch (err: any) {
      setError(err.message || "Failed to start enrollment");
    } finally {
      setLoading(false);
    }
  }

  async function handleCompleteEnrollment() {
    if (!enrollChallenge) {
      setError("Please initiate enrollment challenge first");
      return;
    }
    setLoading(true);
    setError(null);
    setSuccess(null);
    try {
      const vector = generatePlaygroundVector(0.15, 0.0);
      await api.face.completeEnrollment({
        challenge: enrollChallenge,
        templateVector: vector,
        livenessPassed: true,
        qualityScore: enrollQuality,
        policyVersion: "v1.0",
        activeGesturePayload: buildActiveGesturePayload(enrollGestures, 0.94)
      });
      setSuccess("Facial biometric profile enrolled and encrypted with AES-256-GCM successfully!");
      setEnrollChallenge(null);
      await loadFaceStatus();
    } catch (err: any) {
      setError(err.message || "Enrollment failed");
    } finally {
      setLoading(false);
    }
  }

  // 2. 1:1 Verification Test Runner
  async function handleRunVerification(identityType: "genuine" | "impostor") {
    setLoading(true);
    setError(null);
    setSuccess(null);
    setEvaluation(null);

    try {
      // Genuine sample has low noise (simulates same user); impostor sample uses different frequency seed
      const seed = identityType === "genuine" ? 0.15 : 0.45;
      const noise = identityType === "genuine" ? 0.05 : 0.25;
      const capturedVector = generatePlaygroundVector(seed, noise);

      const resp = await api.face.testPlaygroundVerification({
        templateVector: capturedVector,
        customThreshold: threshold,
        confidencePolicy: confidencePolicy,
        livenessPassed: simulateLiveness
      });

      if (resp) {
        setEvaluation(resp);
        if (resp.verified) {
          setSuccess(`1:1 Match Accepted! Cosine similarity: ${resp.matchScore.toFixed(4)}`);
        } else {
          setError(`Verification Rejected: ${resp.decisionOutcome} (${resp.message})`);
        }
      }
    } catch (err: any) {
      setError(err.message || "Verification test execution failed");
    } finally {
      setLoading(false);
    }
  }

  // Stage 4.4 / 4.5 Multi-Modal Risk Fusion & Attack Simulation Runner
  async function handleRunRiskInspect(modeOverride?: "GENUINE_HIGH" | "BORDERLINE" | "OOD_SPOOF" | "MISSING_ML") {
    const mode = modeOverride ?? simulationMode;
    setSimulationMode(mode);
    setLoading(true);
    setError(null);
    setSuccess(null);
    setRiskEvaluation(null);

    try {
      const seed = mode === "OOD_SPOOF" ? 0.45 : 0.15;
      const noise = mode === "OOD_SPOOF" ? 0.25 : mode === "BORDERLINE" ? 0.14 : 0.04;
      const capturedVector = generatePlaygroundVector(seed, noise);
      const resp = await api.face.inspectRiskPlayground({
        templateVector: capturedVector,
        customThreshold: threshold,
        confidencePolicy,
        livenessPassed: simulateLiveness,
        simulationMode: mode
      });
      if (resp) {
        setRiskEvaluation(resp);
        if (resp.decisionOutcome === "REJECTED") {
          setError(`Risk Fusion Rejected (${resp.reasonCode}): ${resp.message}`);
        } else if (resp.decisionOutcome === "STEP_UP_REQUIRED") {
          setSuccess(`Passkey Step-Up Triggered (${resp.reasonCode}): P(Genuine)=${resp.jointPosteriorProbability.toFixed(4)}`);
        } else {
          setSuccess(`High Assurance Evaluated (${resp.reasonCode}): P(Genuine)=${resp.jointPosteriorProbability.toFixed(4)}`);
        }
      }
    } catch (err: any) {
      setError(err.message || "Risk fusion inspection failed");
    } finally {
      setLoading(false);
    }
  }

  // 3. Permanent Profile Sanitization (GDPR Article 17 Erasure)
  async function handleDeleteProfile() {
    if (!confirm("Are you sure you want to permanently delete and sanitize your enrolled biometric template? This action zeros out template bytes in memory and database.")) {
      return;
    }
    setLoading(true);
    setError(null);
    setSuccess(null);
    try {
      await api.face.deleteProfile();
      setSuccess("Biometric template bytes permanently zeroed and consent revoked (GDPR Article 17 Erasure confirmed).");
      setEvaluation(null);
      await loadFaceStatus();
    } catch (err: any) {
      setError(err.message || "Failed to delete profile");
    } finally {
      setLoading(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 p-4 md:p-8">
      <div className="max-w-6xl mx-auto space-y-6">
        {/* Navigation Breadcrumb */}
        <div className="flex items-center space-x-2 text-xs md:text-sm text-slate-400">
          <Link href="/dashboard" className="hover:text-blue-400 transition-colors">
            Dashboard
          </Link>
          <ChevronRight className="w-4 h-4" />
          <Link href="/playground/passkey" className="hover:text-blue-400 transition-colors">
            Playgrounds
          </Link>
          <ChevronRight className="w-4 h-4" />
          <span className="text-slate-200 font-medium">Face Verification &amp; PAD Playground (Stage 4.5)</span>
        </div>

        {/* Header Banner */}
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-xl relative overflow-hidden">
          <div className="absolute top-0 right-0 w-80 h-80 bg-blue-500/10 rounded-full blur-3xl pointer-events-none" />
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="flex items-center space-x-3">
                <div className="p-2.5 bg-blue-500/20 text-blue-400 rounded-lg border border-blue-500/30">
                  <ScanFace className="w-7 h-7" />
                </div>
                <div>
                  <h1 className="text-2xl font-bold tracking-tight text-white flex items-center gap-2">
                    UMD Face Biometric Playground
                    <span className="text-xs font-semibold px-2 py-0.5 rounded-full bg-blue-500/20 text-blue-400 border border-blue-500/40">
                      Phase 4 PAD &amp; Risk Fusion
                    </span>
                  </h1>
                  <p className="text-sm text-slate-400">
                    1:1 Identity Verification, Active Gesture PAD, Joint Risk Fusion &amp; Stage 4.5 Activation Guard
                  </p>
                </div>
              </div>
            </div>

            {/* Quick Status Pill */}
            <div className="flex items-center space-x-3 bg-slate-950/70 border border-slate-800 px-4 py-2.5 rounded-lg text-sm">
              <div className="flex items-center space-x-2">
                <span className={`w-2.5 h-2.5 rounded-full ${status?.enrolled ? "bg-emerald-400" : "bg-amber-400"}`} />
                <span className="text-slate-300 font-medium">
                  {status?.enrolled ? "Template Enrolled" : "No Profile Enrolled"}
                </span>
              </div>
              <span className="text-slate-600">|</span>
              <span className={`text-xs font-mono ${gateStatus?.runtimeStandaloneEligible ? "text-emerald-400" : "text-amber-300"}`}>
                Standalone: {gateStatus?.runtimeStandaloneEligible ? "GATED ON" : "LOCKED (Passkey Required)"}
              </span>
            </div>
          </div>

          {/* Stage 4.5 Security & Calibration Notice Banner */}
          <div className="mt-4 p-3 bg-amber-500/10 border border-amber-500/30 rounded-lg flex items-start space-x-3 text-xs text-amber-300">
            <AlertTriangle className="w-4 h-4 shrink-0 mt-0.5" />
            <div>
              <span className="font-semibold">Stage 4.5 Activation Guard Status:</span>{" "}
              Standalone biometric login stays <span className="font-mono font-bold">allow_face_standalone=false</span>{" "}
              unless calibrated risk fusion ({gateStatus?.calibrationOrigin || "DESIGN_TARGET_UNVERIFIED_CORPUS"}), pinned Track B ML ONNX weights, informed admin risk disclaimer, and a verified{" "}
              <span className="font-mono">&ge; 30,000</span>-comparison ISO/IEC 30107-3 evaluation gate are active.
            </div>
          </div>
        </div>

        {/* Global Notifications */}
        {error && (
          <div className="p-4 bg-red-500/10 border border-red-500/30 text-red-400 rounded-lg flex items-center justify-between text-sm">
            <div className="flex items-center space-x-2">
              <XCircle className="w-5 h-5 shrink-0" />
              <span>{error}</span>
            </div>
            <button onClick={() => setError(null)} className="text-xs text-red-300 hover:underline">Dismiss</button>
          </div>
        )}

        {success && (
          <div className="p-4 bg-emerald-500/10 border border-emerald-500/30 text-emerald-400 rounded-lg flex items-center justify-between text-sm">
            <div className="flex items-center space-x-2">
              <CheckCircle2 className="w-5 h-5 shrink-0" />
              <span>{success}</span>
            </div>
            <button onClick={() => setSuccess(null)} className="text-xs text-emerald-300 hover:underline">Dismiss</button>
          </div>
        )}

        {/* Playground Navigation Tabs */}
        <div className="flex border-b border-slate-800 space-x-2">
          <button
            onClick={() => setActiveTab("runner")}
            className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors flex items-center space-x-2 ${
              activeTab === "runner"
                ? "border-blue-500 text-blue-400"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Sliders className="w-4 h-4" />
            <span>1:1 Verification Runner</span>
          </button>
          <button
            onClick={() => setActiveTab("enrollment")}
            className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors flex items-center space-x-2 ${
              activeTab === "enrollment"
                ? "border-blue-500 text-blue-400"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Eye className="w-4 h-4" />
            <span>Enrollment & Consent</span>
          </button>
          <button
            onClick={() => setActiveTab("pipeline")}
            className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors flex items-center space-x-2 ${
              activeTab === "pipeline"
                ? "border-blue-500 text-blue-400"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Layers className="w-4 h-4" />
            <span>Biometric Pipeline Stages</span>
          </button>
          <button
            onClick={() => setActiveTab("privacy")}
            className={`px-4 py-2.5 text-sm font-medium border-b-2 transition-colors flex items-center space-x-2 ${
              activeTab === "privacy"
                ? "border-blue-500 text-blue-400"
                : "border-transparent text-slate-400 hover:text-slate-200"
            }`}
          >
            <Shield className="w-4 h-4" />
            <span>Privacy & Data Sanitization</span>
          </button>
        </div>

        {/* Tab 1: 1:1 Verification Runner */}
        {activeTab === "runner" && (
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
            {/* Left Column: Camera Preview and Controls */}
            <div className="lg:col-span-6 space-y-4">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-lg space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold text-slate-200 flex items-center gap-2">
                    <Camera className="w-4 h-4 text-blue-400" />
                    Live Camera Capture
                  </h3>
                  <button
                    onClick={cameraActive ? stopCamera : startCamera}
                    className={`px-3 py-1.5 rounded-lg text-xs font-semibold flex items-center space-x-1.5 transition-colors ${
                      cameraActive
                        ? "bg-red-500/20 text-red-300 border border-red-500/40 hover:bg-red-500/30"
                        : "bg-blue-600 text-white hover:bg-blue-500"
                    }`}
                  >
                    <Camera className="w-3.5 h-3.5" />
                    <span>{cameraActive ? "Stop Camera" : "Start Camera"}</span>
                  </button>
                </div>

                {/* Video and Overlay Canvas Container */}
                <div className="relative aspect-video bg-slate-950 rounded-lg overflow-hidden border border-slate-800 flex items-center justify-center">
                  <video
                    ref={videoRef}
                    playsInline
                    muted
                    className={`w-full h-full object-cover ${cameraActive ? "block" : "hidden"}`}
                  />
                  <canvas
                    ref={canvasRef}
                    width={480}
                    height={360}
                    className={`absolute inset-0 w-full h-full pointer-events-none ${cameraActive ? "block" : "hidden"}`}
                  />
                  {!cameraActive && (
                    <div className="text-center p-6 space-y-2">
                      <ScanFace className="w-12 h-12 text-slate-700 mx-auto" />
                      <p className="text-xs text-slate-400">
                        Camera preview is inactive. Click &quot;Start Camera&quot; to test browser video stream, or trigger synthetic vector tests below.
                      </p>
                    </div>
                  )}
                </div>

                {/* Verification Control Sliders */}
                <div className="p-4 bg-slate-950 rounded-lg border border-slate-800 space-y-4">
                  <h4 className="text-xs font-semibold uppercase tracking-wider text-slate-400 flex items-center justify-between">
                    <span>Threshold & Policy Configurations</span>
                    <span className="text-blue-400 font-mono">{threshold.toFixed(2)}</span>
                  </h4>

                  {/* Threshold Slider */}
                  <div className="space-y-1">
                    <div className="flex justify-between text-xs text-slate-400">
                      <span>Lenient (0.50)</span>
                      <span className="font-semibold text-slate-200">Current Threshold: {threshold.toFixed(2)}</span>
                      <span>Strict (0.95)</span>
                    </div>
                    <input
                      type="range"
                      min={0.50}
                      max={0.95}
                      step={0.01}
                      value={threshold}
                      onChange={(e) => setThreshold(parseFloat(e.target.value))}
                      className="w-full h-1.5 bg-slate-800 rounded-lg appearance-none cursor-pointer accent-blue-500"
                    />
                  </div>

                  {/* Confidence Policy Selector */}
                  <div className="grid grid-cols-2 gap-2 text-xs">
                    <button
                      onClick={() => setConfidencePolicy("STANDARD")}
                      className={`p-2 rounded border text-left transition-colors ${
                        confidencePolicy === "STANDARD"
                          ? "bg-blue-500/20 border-blue-500 text-blue-300 font-semibold"
                          : "bg-slate-900 border-slate-800 text-slate-400 hover:border-slate-700"
                      }`}
                    >
                      <div className="font-medium">STANDARD</div>
                      <div className="text-[10px] text-slate-400">Threshold: 0.72 (Low-risk SaaS)</div>
                    </button>
                    <button
                      onClick={() => setConfidencePolicy("HIGH_ASSURANCE")}
                      className={`p-2 rounded border text-left transition-colors ${
                        confidencePolicy === "HIGH_ASSURANCE"
                          ? "bg-blue-500/20 border-blue-500 text-blue-300 font-semibold"
                          : "bg-slate-900 border-slate-800 text-slate-400 hover:border-slate-700"
                      }`}
                    >
                      <div className="font-medium">HIGH_ASSURANCE</div>
                      <div className="text-[10px] text-slate-400">Threshold: 0.82+ (Privileged ops)</div>
                    </button>
                  </div>

                  {/* Liveness Simulation Toggle */}
                  <div className="flex items-center justify-between pt-1">
                    <span className="text-xs text-slate-300">Simulate Liveness Check:</span>
                    <button
                      onClick={() => setSimulateLiveness(!simulateLiveness)}
                      className={`px-2.5 py-1 rounded text-xs font-medium transition-colors ${
                        simulateLiveness
                          ? "bg-emerald-500/20 text-emerald-400 border border-emerald-500/30"
                          : "bg-red-500/20 text-red-400 border border-red-500/30"
                      }`}
                    >
                      {simulateLiveness ? "Liveness PASSED" : "Liveness FAILED"}
                    </button>
                  </div>
                </div>

                {/* Verification Action Buttons */}
                <div className="grid grid-cols-2 gap-3">
                  <button
                    disabled={loading || !status?.enrolled}
                    onClick={() => handleRunVerification("genuine")}
                    className="w-full py-2.5 px-4 bg-emerald-600 hover:bg-emerald-500 text-white font-semibold rounded-lg text-sm shadow-md transition-colors flex items-center justify-center space-x-2 disabled:opacity-50"
                  >
                    <CheckCircle2 className="w-4 h-4" />
                    <span>Test Genuine (1:1 Match)</span>
                  </button>
                  <button
                    disabled={loading || !status?.enrolled}
                    onClick={() => handleRunVerification("impostor")}
                    className="w-full py-2.5 px-4 bg-rose-600 hover:bg-rose-500 text-white font-semibold rounded-lg text-sm shadow-md transition-colors flex items-center justify-center space-x-2 disabled:opacity-50"
                  >
                    <XCircle className="w-4 h-4" />
                    <span>Test Impostor (Reject)</span>
                  </button>
                </div>
              </div>
            </div>

            {/* Right Column: Score Inspector & Evaluation Result */}
            <div className="lg:col-span-6 space-y-4">
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-lg space-y-4">
                <h3 className="font-semibold text-slate-200 flex items-center gap-2">
                  <Cpu className="w-4 h-4 text-blue-400" />
                  Score & Decision Inspector
                </h3>

                {evaluation ? (
                  <div className="space-y-4">
                    {/* Primary Match Result Badge */}
                    <div
                      className={`p-4 rounded-xl border flex items-center justify-between ${
                        evaluation.verified
                          ? "bg-emerald-500/10 border-emerald-500/30 text-emerald-300"
                          : "bg-rose-500/10 border-rose-500/30 text-rose-300"
                      }`}
                    >
                      <div className="space-y-1">
                        <div className="text-xs uppercase font-bold tracking-wider opacity-75">
                          Verification Decision
                        </div>
                        <div className="text-xl font-bold flex items-center gap-2">
                          {evaluation.verified ? (
                            <>
                              <CheckCircle2 className="w-6 h-6 text-emerald-400" />
                              <span>ACCEPTED (1:1 MATCH)</span>
                            </>
                          ) : (
                            <>
                              <XCircle className="w-6 h-6 text-rose-400" />
                              <span>{evaluation.decisionOutcome}</span>
                            </>
                          )}
                        </div>
                      </div>

                      <div className="text-right">
                        <div className="text-xs uppercase font-bold tracking-wider opacity-75">
                          Confidence Tier
                        </div>
                        <span
                          className={`inline-block px-2.5 py-0.5 rounded-full text-xs font-bold ${
                            evaluation.confidenceLevel === "HIGH"
                              ? "bg-emerald-500/30 text-emerald-300 border border-emerald-400"
                              : evaluation.confidenceLevel === "MEDIUM"
                              ? "bg-blue-500/30 text-blue-300 border border-blue-400"
                              : "bg-amber-500/30 text-amber-300 border border-amber-400"
                          }`}
                        >
                          {evaluation.confidenceLevel}
                        </span>
                      </div>
                    </div>

                    {/* Numeric Score Breakdown */}
                    <div className="grid grid-cols-2 gap-3 text-xs">
                      <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
                        <div className="text-slate-400">Raw Cosine Similarity:</div>
                        <div className="text-lg font-mono font-bold text-slate-100">
                          {evaluation.matchScore.toFixed(4)}
                        </div>
                      </div>
                      <div className="p-3 bg-slate-950 rounded-lg border border-slate-800">
                        <div className="text-slate-400">Policy Threshold Applied:</div>
                        <div className="text-lg font-mono font-bold text-slate-100">
                          {evaluation.thresholdApplied.toFixed(4)}
                        </div>
                      </div>
                    </div>

                    {/* Score Bar Visualization */}
                    <div className="space-y-1.5 p-3 bg-slate-950 rounded-lg border border-slate-800">
                      <div className="flex justify-between text-[11px] text-slate-400">
                        <span>Score: {evaluation.matchScore.toFixed(4)}</span>
                        <span>Threshold: {evaluation.thresholdApplied.toFixed(4)}</span>
                      </div>
                      <div className="relative w-full h-3 bg-slate-800 rounded-full overflow-hidden">
                        {/* Threshold mark */}
                        <div
                          className="absolute top-0 bottom-0 w-1 bg-amber-400 z-10"
                          style={{ left: `${evaluation.thresholdApplied * 100}%` }}
                        />
                        {/* Score fill */}
                        <div
                          className={`h-full rounded-full transition-all duration-500 ${
                            evaluation.verified ? "bg-emerald-500" : "bg-rose-500"
                          }`}
                          style={{ width: `${Math.max(0, Math.min(100, evaluation.matchScore * 100))}%` }}
                        />
                      </div>
                    </div>

                    {/* Verification Message */}
                    <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 text-xs text-slate-300">
                      <div className="text-slate-400 mb-0.5">Engine Diagnostic Message:</div>
                      <div>{evaluation.message}</div>
                    </div>
                  </div>
                ) : (
                  <div className="p-8 text-center text-slate-400 space-y-2">
                    <Sliders className="w-10 h-10 mx-auto text-slate-700" />
                    <p className="text-xs">
                      No verification executed yet. Click &quot;Test Genuine&quot; or &quot;Test Impostor&quot; to inspect real-time scoring.
                    </p>
                  </div>
                )}
              </div>

              {/* Stage 4.4 / 4.5 PAD Breakdown & Attack Simulator */}
              <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-lg space-y-4">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold text-slate-200 flex items-center gap-2">
                    <Shield className="w-4 h-4 text-emerald-400" />
                    Stage 4.4/4.5 Risk Fusion &amp; Attack Simulator
                  </h3>
                  <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300">
                    {gateStatus?.faceAntiSpoofingMode || "CHALLENGE_RESPONSE"}
                  </span>
                </div>

                {/* Active Gesture Prompt Preview */}
                <div className="p-3 bg-slate-950 rounded-lg border border-slate-800 flex items-center justify-between text-xs">
                  <span className="text-slate-400">Active Gesture Guide ({gateStatus?.padActionCount ?? 2} steps):</span>
                  <div className="flex items-center gap-1.5 font-mono text-blue-300">
                    {(gateStatus?.requiredGestures || ["BLINK", "TURN_LEFT"]).map((g, idx) => (
                      <span key={idx} className="px-2 py-0.5 rounded bg-blue-500/15 border border-blue-500/30">
                        {idx + 1}. {g}
                      </span>
                    ))}
                  </div>
                </div>

                {/* Simulation Buttons */}
                <div className="grid grid-cols-2 gap-2 text-xs">
                  <button
                    disabled={loading || !status?.enrolled}
                    onClick={() => handleRunRiskInspect("GENUINE_HIGH")}
                    className="p-2.5 rounded-lg bg-emerald-600/20 border border-emerald-500/40 text-emerald-300 hover:bg-emerald-600/30 font-medium disabled:opacity-50"
                  >
                    Simulate Genuine + Live ML
                  </button>
                  <button
                    disabled={loading || !status?.enrolled}
                    onClick={() => handleRunRiskInspect("BORDERLINE")}
                    className="p-2.5 rounded-lg bg-amber-600/20 border border-amber-500/40 text-amber-300 hover:bg-amber-600/30 font-medium disabled:opacity-50"
                  >
                    Simulate Borderline Blur
                  </button>
                  <button
                    disabled={loading || !status?.enrolled}
                    onClick={() => handleRunRiskInspect("OOD_SPOOF")}
                    className="p-2.5 rounded-lg bg-rose-600/20 border border-rose-500/40 text-rose-300 hover:bg-rose-600/30 font-medium disabled:opacity-50"
                  >
                    Simulate Virtual-Cam / Spoof
                  </button>
                  <button
                    disabled={loading || !status?.enrolled}
                    onClick={() => handleRunRiskInspect("MISSING_ML")}
                    className="p-2.5 rounded-lg bg-sky-600/20 border border-sky-500/40 text-sky-300 hover:bg-sky-600/30 font-medium disabled:opacity-50"
                  >
                    Simulate Missing ML (Non-Imputed)
                  </button>
                </div>

                {riskEvaluation && (
                  <div className="p-3.5 bg-slate-950 rounded-xl border border-slate-800 space-y-2.5 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-semibold text-white">Outcome: {riskEvaluation.decisionOutcome}</span>
                      <span className="font-mono text-slate-400">{riskEvaluation.reasonCode}</span>
                    </div>
                    <div className="grid grid-cols-3 gap-2 font-mono text-[11px]">
                      <div className="p-2 rounded bg-slate-900 border border-slate-800">
                        <div className="text-slate-400">Joint P(Genuine)</div>
                        <div className="text-slate-100 font-bold">{riskEvaluation.jointPosteriorProbability.toFixed(4)}</div>
                      </div>
                      <div className="p-2 rounded bg-slate-900 border border-slate-800">
                        <div className="text-slate-400">Mahalanobis D_M</div>
                        <div className="text-slate-100 font-bold">
                          {riskEvaluation.mahalanobisDistance != null ? riskEvaluation.mahalanobisDistance.toFixed(3) : "N/A"}
                        </div>
                      </div>
                      <div className="p-2 rounded bg-slate-900 border border-slate-800">
                        <div className="text-slate-400">ML P_cal / Flow</div>
                        <div className="text-slate-100 font-bold">
                          {riskEvaluation.calibratedPadProbability != null ? riskEvaluation.calibratedPadProbability.toFixed(2) : "null"} /{" "}
                          {riskEvaluation.opticalFlowScore != null ? riskEvaluation.opticalFlowScore.toFixed(2) : "null"}
                        </div>
                      </div>
                    </div>
                    <div className="flex items-center justify-between text-[11px] text-slate-400 pt-1">
                      <span>Origin: {riskEvaluation.calibrationOrigin}</span>
                      <span>Session Issued: {String(riskEvaluation.sessionIssued)}</span>
                    </div>
                  </div>
                )}
              </div>
            </div>
          </div>
        )}

        {/* Tab 2: Enrollment & Informed Consent */}
        {activeTab === "enrollment" && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-lg space-y-6 max-w-3xl mx-auto">
            <div className="space-y-1">
              <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                <Eye className="w-5 h-5 text-blue-400" />
                Facial Biometric Enrollment Workflow
              </h3>
              <p className="text-xs text-slate-400">
                Enroll a new biometric reference template vector with informed consent and AES-256-GCM encryption.
              </p>
            </div>

            {/* Consent Status Card */}
            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-3">
              <div className="flex items-center justify-between">
                <span className="text-sm font-medium text-slate-200">GDPR Biometric Consent:</span>
                <span
                  className={`text-xs px-2.5 py-0.5 rounded-full font-semibold ${
                    consentGranted ? "bg-emerald-500/20 text-emerald-400" : "bg-amber-500/20 text-amber-400"
                  }`}
                >
                  {consentGranted ? "Consent Granted (v1.0)" : "Pending Explicit Consent"}
                </span>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed">
                Biometric templates require explicit user consent. We store only mathematical vectors, never raw images.
              </p>
              {!consentGranted && (
                <button
                  onClick={() => setConsentModalOpen(true)}
                  className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-medium transition-colors"
                >
                  Review & Sign Biometric Consent
                </button>
              )}
            </div>

            {/* Step-by-Step Enrollment Controls */}
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-4">
                <button
                  disabled={loading || !consentGranted}
                  onClick={handleStartEnrollment}
                  className="p-4 bg-slate-950 border border-slate-800 rounded-xl hover:border-blue-500 text-left transition-colors disabled:opacity-50"
                >
                  <div className="text-xs text-blue-400 font-semibold mb-1">Step 1</div>
                  <div className="font-medium text-sm text-white">Initialize Enrollment</div>
                  <div className="text-[11px] text-slate-400 mt-1">Generate single-use challenge nonce</div>
                </button>

                <button
                  disabled={loading || !enrollChallenge}
                  onClick={handleCompleteEnrollment}
                  className="p-4 bg-slate-950 border border-slate-800 rounded-xl hover:border-emerald-500 text-left transition-colors disabled:opacity-50"
                >
                  <div className="text-xs text-emerald-400 font-semibold mb-1">Step 2</div>
                  <div className="font-medium text-sm text-white">Capture & Encrypt Template</div>
                  <div className="text-[11px] text-slate-400 mt-1">Extract 128-d vector & store AES-GCM</div>
                </button>
              </div>

              {enrollChallenge && (
                <div className="p-3 bg-blue-500/10 border border-blue-500/30 rounded-lg text-xs font-mono text-blue-300">
                  Active Challenge Nonce: {enrollChallenge}
                </div>
              )}
            </div>
          </div>
        )}

        {/* Tab 3: Biometric Pipeline Stages */}
        {activeTab === "pipeline" && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-lg space-y-6">
            <h3 className="text-lg font-semibold text-white flex items-center gap-2">
              <Layers className="w-5 h-5 text-blue-400" />
              Decoupled Biometric Architecture
            </h3>

            <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
              {/* Stage 1 */}
              <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-2">
                <div className="text-xs font-bold text-blue-400 uppercase tracking-wider">Stage 1</div>
                <h4 className="font-medium text-sm text-white">Face Detection</h4>
                <p className="text-xs text-slate-400">
                  Validates frame boundaries, quality score at least 0.50, and enforces exactly 1 human face (N=1). Rejects multi-face attacks.
                </p>
                <div className="text-[10px] font-mono text-slate-500 bg-slate-900 p-1.5 rounded">
                  FaceDetector.java
                </div>
              </div>

              {/* Stage 2 */}
              <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-2">
                <div className="text-xs font-bold text-blue-400 uppercase tracking-wider">Stage 2</div>
                <h4 className="font-medium text-sm text-white">Facial Alignment</h4>
                <p className="text-xs text-slate-400">
                  Extracts 5 facial landmarks (eyes, nose, mouth corners) to measure roll angle. Rejects tilt over 35 degrees for affine invariance.
                </p>
                <div className="text-[10px] font-mono text-slate-500 bg-slate-900 p-1.5 rounded">
                  FaceAligner.java
                </div>
              </div>

              {/* Stage 3 */}
              <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-2">
                <div className="text-xs font-bold text-blue-400 uppercase tracking-wider">Stage 3</div>
                <h4 className="font-medium text-sm text-white">L2 Feature Extraction</h4>
                <p className="text-xs text-slate-400">
                  Verifies sample variance at least 1e-4 (rejecting flat vectors) and normalizes embedding to unit hypersphere.
                </p>
                <div className="text-[10px] font-mono text-slate-500 bg-slate-900 p-1.5 rounded">
                  FeatureExtractor.java
                </div>
              </div>

              {/* Stage 4 */}
              <div className="p-4 bg-slate-950 border border-slate-800 rounded-xl space-y-2">
                <div className="text-xs font-bold text-blue-400 uppercase tracking-wider">Stage 4</div>
                <h4 className="font-medium text-sm text-white">Cosine 1:1 Verification</h4>
                <p className="text-xs text-slate-400">
                  Computes Cosine Similarity against enrolled template, evaluates against policy threshold, and classifies confidence tier.
                </p>
                <div className="text-[10px] font-mono text-slate-500 bg-slate-900 p-1.5 rounded">
                  FaceVerifier.java
                </div>
              </div>
            </div>
          </div>
        )}

        {/* Tab 4: Privacy & Data Sanitization */}
        {activeTab === "privacy" && (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 shadow-lg space-y-6 max-w-3xl mx-auto">
            <div className="space-y-1">
              <h3 className="text-lg font-semibold text-white flex items-center gap-2">
                <Shield className="w-5 h-5 text-blue-400" />
                Biometric Privacy & GDPR Article 17 Erasure
              </h3>
              <p className="text-xs text-slate-400">
                Manage stored biometric templates, encryption key versions, and perform permanent data sanitization.
              </p>
            </div>

            <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 space-y-3 text-xs">
              <div className="flex justify-between">
                <span className="text-slate-400">Enrolled Status:</span>
                <span className="font-semibold text-slate-200">{status?.enrolled ? "Active Template" : "None"}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Model Architecture:</span>
                <span className="font-mono text-slate-200">{status?.modelVersion || "v1.2-facenet-512"}</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Encryption Method:</span>
                <span className="font-mono text-slate-200">AES-256-GCM (Authenticated Key Ver 1)</span>
              </div>
              <div className="flex justify-between">
                <span className="text-slate-400">Sanitized Timestamp:</span>
                <span className="font-mono text-slate-200">{status?.sanitizedAt || "Not sanitized"}</span>
              </div>
            </div>

            {/* Permanent Deletion Button */}
            <div className="p-4 bg-red-500/10 border border-red-500/30 rounded-xl space-y-3">
              <div className="flex items-center space-x-2 text-sm font-semibold text-red-300">
                <Trash2 className="w-4 h-4" />
                <span>Permanent Biometric Erasure</span>
              </div>
              <p className="text-xs text-red-400/80 leading-relaxed">
                Clicking delete will immediately overwrite all biometric template bytes with zeros in memory and database, revoke consent records, and write an immutable security audit event.
              </p>
              <button
                disabled={loading || !status?.enrolled}
                onClick={handleDeleteProfile}
                className="px-4 py-2 bg-red-600 hover:bg-red-500 text-white rounded-lg text-xs font-semibold transition-colors disabled:opacity-50"
              >
                Permanently Sanitize & Delete Biometric Profile
              </button>
            </div>
          </div>
        )}

        {/* Informed Consent Modal */}
        {consentModalOpen && (
          <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm">
            <div className="bg-slate-900 border border-slate-800 rounded-2xl max-w-lg w-full p-6 space-y-5 shadow-2xl">
              <div className="flex items-center space-x-3">
                <div className="p-2.5 bg-blue-500/20 text-blue-400 rounded-xl">
                  <Shield className="w-6 h-6" />
                </div>
                <div>
                  <h3 className="text-lg font-bold text-white">Biometric Data Processing Consent</h3>
                  <p className="text-xs text-slate-400">Policy Version 1.0 (GDPR & ISO/IEC 19795)</p>
                </div>
              </div>

              <div className="p-4 bg-slate-950 rounded-xl border border-slate-800 text-xs text-slate-300 space-y-2.5 max-h-60 overflow-y-auto leading-relaxed">
                <p className="font-semibold text-white">1. Purpose of Processing</p>
                <p>
                  UMD ID extracts mathematical landmark vectors from camera captures exclusively for 1:1 identity verification.
                </p>
                <p className="font-semibold text-white">2. No Photo Storage</p>
                <p>
                  No raw photos, video frames, or facial images are ever stored on our servers. Biometric data is stored exclusively as an encrypted 128-dimensional mathematical vector.
                </p>
                <p className="font-semibold text-white">3. Authenticated Encryption</p>
                <p>
                  Templates are encrypted at rest using AES-256-GCM with versioned cryptographic keys.
                </p>
                <p className="font-semibold text-white">4. Right to Erasure</p>
                <p>
                  You may permanently sanitize and delete your biometric template at any time from your account settings.
                </p>
              </div>

              <label className="flex items-start space-x-3 cursor-pointer text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={consentGranted}
                  onChange={(e) => setConsentGranted(e.target.checked)}
                  className="mt-0.5 rounded border-slate-700 bg-slate-800 text-blue-500 focus:ring-blue-500"
                />
                <span>
                  I have read and agree to the biometric data collection terms for 1:1 facial identity verification.
                </span>
              </label>

              <div className="flex justify-end space-x-3 pt-2">
                <button
                  onClick={() => setConsentModalOpen(false)}
                  className="px-4 py-2 bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg text-xs font-medium"
                >
                  Cancel
                </button>
                <button
                  disabled={!consentGranted}
                  onClick={() => setConsentModalOpen(false)}
                  className="px-4 py-2 bg-blue-600 hover:bg-blue-500 text-white rounded-lg text-xs font-semibold disabled:opacity-50"
                >
                  Confirm Consent
                </button>
              </div>
            </div>
          </div>
        )}
      </div>
    </div>
  );
}
