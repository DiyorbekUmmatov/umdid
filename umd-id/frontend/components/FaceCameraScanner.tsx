"use client";

import React, { useCallback, useEffect, useRef, useState } from "react";
import { ArrowDown, ArrowLeft, ArrowRight, ArrowUp, RefreshCw, ScanFace, ShieldAlert, type LucideIcon } from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { cn } from "@/lib/utils";
import { extractFaceVector, calculateMotion, buildActiveGesturePayload, ActiveGesturePayloadDto } from "@/lib/faceRecognition";

/** One camera frame of a guided capture, as the backend expects it. */
export type FaceFrame = { step: number; image: string };

export type FaceCapture =
  | { kind: "frames"; frames: FaceFrame[] }
  | {
      kind: "legacy";
      templateVector: number[];
      livenessPassed: boolean;
      qualityScore: number;
      activeGesturePayload?: ActiveGesturePayloadDto;
    };

interface FaceCameraScannerProps {
  mode: "enroll" | "verify";
  /** Head poses issued by the server (CENTER, LEFT, RIGHT, UP, DOWN). Enables 3D capture. */
  poseSteps?: string[];
  /** Legacy gesture prompts, used only when the server has no face service. */
  requiredGestures?: string[];
  onCapture: (data: FaceCapture) => void;
  isLoading?: boolean;
}

// Each prompt is shown for STEP_MS. Three frames are taken while the head moves; the
// server keeps the ones where the pose is reached, so a slow reaction still counts.
const SETTLE_MS = 900;
const STEP_MS = 2300;
const SHOTS_AT = [1000, 1500, 2000];
const MAX_SIDE = 960;
const MAX_BYTES = 590_000;

const POSE_ICON: Record<string, LucideIcon | null> = {
  CENTER: null,
  LEFT: ArrowLeft,
  RIGHT: ArrowRight,
  UP: ArrowUp,
  DOWN: ArrowDown,
};

const wait = (ms: number) => new Promise((resolve) => setTimeout(resolve, ms));

/** An unmirrored JPEG of the current video frame, base64 without the data: prefix. */
async function grabFrame(video: HTMLVideoElement): Promise<string> {
  const ratio = Math.min(1, MAX_SIDE / Math.max(video.videoWidth, video.videoHeight));
  const canvas = document.createElement("canvas");
  canvas.width = Math.round(video.videoWidth * ratio);
  canvas.height = Math.round(video.videoHeight * ratio);
  const ctx = canvas.getContext("2d");
  if (!ctx) throw new Error("canvas unavailable");
  ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
  for (const quality of [0.9, 0.8, 0.65]) {
    const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/jpeg", quality));
    if (blob && blob.size <= MAX_BYTES) {
      const url = await new Promise<string>((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result));
        reader.onerror = () => reject(reader.error);
        reader.readAsDataURL(blob);
      });
      return url.slice(url.indexOf(",") + 1);
    }
  }
  throw new Error("frame too large");
}

export function FaceCameraScanner({
  mode,
  poseSteps,
  requiredGestures = ["BLINK", "TURN_LEFT"],
  onCapture,
  isLoading = false,
}: FaceCameraScannerProps) {
  const { t } = useTranslation();
  const videoRef = useRef<HTMLVideoElement>(null);
  const canvasRef = useRef<HTMLCanvasElement>(null);
  const cancelled = useRef(false);

  const [streamActive, setStreamActive] = useState(false);
  const [cameraError, setCameraError] = useState<string | null>(null);
  const [stepIndex, setStepIndex] = useState(-1);
  const [phase, setPhase] = useState<"positioning" | "capturing" | "analyzing">("positioning");
  const [progress, setProgress] = useState(0);

  const guided = Array.isArray(poseSteps) && poseSteps.length > 0;

  const stopCamera = useCallback(() => {
    const video = videoRef.current;
    if (video?.srcObject) {
      (video.srcObject as MediaStream).getTracks().forEach((track) => track.stop());
      video.srcObject = null;
    }
    setStreamActive(false);
  }, []);

  const runGuided = useCallback(async () => {
    const video = videoRef.current;
    if (!video || !poseSteps) return;
    setPhase("positioning");
    await wait(SETTLE_MS);
    const frames: FaceFrame[] = [];
    setPhase("capturing");
    for (let i = 0; i < poseSteps.length; i++) {
      if (cancelled.current) return;
      setStepIndex(i);
      let elapsed = 0;
      for (const at of SHOTS_AT) {
        await wait(at - elapsed);
        elapsed = at;
        if (cancelled.current || !video.videoWidth) return;
        frames.push({ step: i, image: await grabFrame(video) });
      }
      await wait(STEP_MS - elapsed);
      setProgress(Math.round(((i + 1) / poseSteps.length) * 100));
    }
    setPhase("analyzing");
    stopCamera();
    onCapture({ kind: "frames", frames });
  }, [poseSteps, onCapture, stopCamera]);

  // Legacy path: kept for servers without the face service. It cannot detect photos.
  const runLegacy = useCallback(() => {
    let previous: Uint8ClampedArray | null = null;
    let checked = 0;
    let motion = 0;
    setPhase("capturing");
    const timer = setInterval(() => {
      const video = videoRef.current;
      const canvas = canvasRef.current;
      if (cancelled.current) return clearInterval(timer);
      if (!video || !canvas || video.readyState < 2) return;
      const ctx = canvas.getContext("2d", { willReadFrequently: true });
      if (!ctx) return;
      canvas.width = 320;
      canvas.height = 240;
      ctx.drawImage(video, 0, 0, canvas.width, canvas.height);
      const data = ctx.getImageData(0, 0, canvas.width, canvas.height).data;
      if (previous) {
        motion += calculateMotion(previous, data);
        checked++;
        setProgress(Math.min(100, Math.floor((checked / 15) * 100)));
        if (checked >= 15) {
          clearInterval(timer);
          const passed = motion / checked >= 0.05;
          setPhase("analyzing");
          onCapture({
            kind: "legacy",
            templateVector: extractFaceVector(video, canvas),
            livenessPassed: passed,
            qualityScore: 0.9,
            activeGesturePayload: passed ? buildActiveGesturePayload(requiredGestures, 0.92) : undefined,
          });
        }
      }
      previous = new Uint8ClampedArray(data);
    }, 120);
  }, [onCapture, requiredGestures]);

  const startCamera = useCallback(async () => {
    cancelled.current = false;
    setCameraError(null);
    setPhase("positioning");
    setStepIndex(-1);
    setProgress(0);
    try {
      if (!navigator.mediaDevices?.getUserMedia) {
        throw Object.assign(new Error(t("face.scanner.unsupported")), { name: "Unsupported" });
      }
      const stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: "user", width: { ideal: 1280 }, height: { ideal: 720 } },
        audio: false,
      });
      const video = videoRef.current;
      if (!video) return;
      video.srcObject = stream;
      await video.play();
      setStreamActive(true);
      if (guided) runGuided();
      else runLegacy();
    } catch (err: any) {
      const hints: Record<string, string> = {
        NotAllowedError: t("face.scanner.denied"),
        PermissionDeniedError: t("face.scanner.denied"),
        NotFoundError: t("face.scanner.noCamera"),
        NotReadableError: t("face.scanner.busy"),
      };
      setCameraError(hints[err?.name] || err?.message || t("face.scanner.unsupported"));
    }
  }, [guided, runGuided, runLegacy, t]);

  useEffect(() => {
    startCamera();
    return () => {
      cancelled.current = true;
      stopCamera();
    };
    // Start once per mount; a new challenge remounts the scanner.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const pose = guided && stepIndex >= 0 ? poseSteps![stepIndex] : null;
  const PoseIcon = pose ? POSE_ICON[pose] : null;
  const analyzing = phase === "analyzing" || isLoading;

  let instruction: string;
  if (analyzing) instruction = t("face.scanner.analyzing");
  else if (phase === "positioning") instruction = t("face.scanner.position");
  else if (guided && pose) instruction = t(`face.pose.${pose}`);
  else instruction = t("face.scanner.holdStill");

  return (
    <div className="flex w-full flex-col items-center">
      <div className="relative flex aspect-[4/3] w-full max-w-sm items-center justify-center overflow-hidden rounded-2xl border border-line-strong bg-surface-sunken">
        {/* The preview is mirrored like a mirror; captured frames are not. */}
        <video
          ref={videoRef}
          playsInline
          muted
          className={cn("h-full w-full -scale-x-100 object-cover", !streamActive && "hidden")}
        />
        <canvas ref={canvasRef} className="hidden" />

        {cameraError && (
          <div className="absolute inset-0 z-20 flex flex-col items-center justify-center bg-surface-sunken/95 p-6 text-center">
            <ShieldAlert className="mb-3 h-10 w-10 text-red-400" strokeWidth={1.5} />
            <p className="mb-1 text-sm font-semibold text-fg">{t("face.scanner.cameraRequired")}</p>
            <p className="mb-4 text-xs leading-relaxed text-fg-muted">{cameraError}</p>
            <button type="button" onClick={startCamera} className="btn btn-secondary btn-sm">
              <RefreshCw className="h-3.5 w-3.5" />
              {t("face.scanner.retry")}
            </button>
          </div>
        )}

        {!streamActive && !cameraError && (
          <div className="flex flex-col items-center p-6 text-center">
            <RefreshCw className="mb-3 h-6 w-6 animate-spin text-fg-subtle" />
            <p className="text-xs text-fg-muted">{analyzing ? t("face.scanner.analyzing") : t("face.scanner.starting")}</p>
          </div>
        )}

        {streamActive && (
          <div className="pointer-events-none absolute inset-0 flex items-center justify-center">
            <div
              className={cn(
                "relative flex h-56 w-44 items-center justify-center overflow-hidden rounded-full border-2 transition-colors duration-300",
                phase === "capturing" ? "border-brand-400" : "border-white/50"
              )}
            >
              <div className="animate-scan-line absolute h-0.5 w-full bg-brand-400/70" />
            </div>

            {PoseIcon && phase === "capturing" && (
              <PoseIcon
                className={cn(
                  "absolute h-10 w-10 text-brand-400 drop-shadow",
                  pose === "LEFT" && "left-6",
                  pose === "RIGHT" && "right-6",
                  pose === "UP" && "top-4",
                  pose === "DOWN" && "bottom-12"
                )}
                strokeWidth={2.25}
              />
            )}

            <div className="absolute bottom-3 flex max-w-[calc(100%-1.5rem)] items-center gap-2 rounded-lg bg-black/70 px-3 py-1.5 text-center text-sm font-semibold leading-snug text-white">
              {guided && phase === "capturing" && poseSteps && (
                <span className="tabular-nums text-brand-400">
                  {stepIndex + 1}/{poseSteps.length}
                </span>
              )}
              {instruction}
            </div>
          </div>
        )}
      </div>

      <div className="mt-3 w-full max-w-sm space-y-2 text-xs">
        <div className="flex items-center justify-between text-fg-muted">
          <span className="inline-flex items-center gap-1.5">
            <ScanFace className="h-3.5 w-3.5" />
            {guided ? t("face.scanner.depthCheck") : t("face.scanner.legacyCheck")}
          </span>
          <span className="font-semibold tabular-nums text-fg">{progress}%</span>
        </div>
        <div className="h-1 w-full overflow-hidden rounded-full bg-neutral-800">
          <div className="h-full bg-brand-400 transition-all duration-300" style={{ width: `${progress}%` }} />
        </div>
        {mode === "enroll" && guided && <p className="text-fg-subtle">{t("face.scanner.enrollHint")}</p>}
      </div>
    </div>
  );
}

/**
 * Turns a backend face error into a sentence for the person. The backend reports retries as
 * "FACE_RETRY:<reason>[:<step>]"; everything else is shown as it is.
 */
export function describeFaceError(
  error: unknown,
  t: (key: string) => string,
  steps?: string[]
): string {
  const err = error as { code?: string; details?: { reason?: string; step?: number }; message?: string } | undefined;
  const code = err?.code;
  const reason = err?.details?.reason;
  const step = err?.details?.step;
  const known = (key: string) => {
    const text = t(key);
    return text === key ? null : text;
  };

  if (code === "FACE_RETRY" && reason) {
    if (reason === "POSE_NOT_REACHED" && typeof step === "number" && steps?.[step]) {
      return `${t("face.retry.POSE_NOT_REACHED")} ${t(`face.pose.${steps[step]}`)}.`;
    }
    const text = known(`face.retry.${reason}`) ?? t("face.retry.UNKNOWN");
    if (typeof step === "number" && steps?.[step]) {
      return `${text} ${t("face.retry.step")} ${step + 1}: ${t(`face.pose.${steps[step]}`)}.`;
    }
    return text;
  }
  if (code === "FACE_LIVENESS_FAILED") return t("face.retry.LIVENESS");
  if (code === "FACE_REENROLL_REQUIRED") return t("face.retry.REENROLL");
  if (code === "FACE_SERVICE_UNAVAILABLE") return t("face.retry.UNAVAILABLE");
  if (code === "FACE_NOT_RECOGNIZED") return t("face.retry.NOT_RECOGNIZED");
  if (code === "FACE_SIGNIN_DISABLED") return t("face.retry.SIGNIN_DISABLED");
  if (code === "FACE_TOO_MANY_ATTEMPTS") return t("face.retry.TOO_MANY_ATTEMPTS");
  return err?.message || t("face.retry.UNKNOWN");
}
