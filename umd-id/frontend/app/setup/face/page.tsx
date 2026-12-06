"use client";

import React, { useEffect, useState } from "react";
import { AlertCircle, Box, CheckCircle2, Lock, RefreshCw, ScanFace, Shuffle, Trash2 } from "lucide-react";
import { useTranslation } from "@/lib/i18n";
import { api } from "@/lib/api";
import { FaceCameraScanner, describeFaceError, type FaceCapture } from "@/components/FaceCameraScanner";

const DEPTH_ENGINE = "FACE_SERVICE_3D";
const DEPTH_MODEL = "sface-2021dec";

type FaceStatus = {
  enrolled: boolean;
  modelVersion?: string;
  engineMode?: string;
  enrolledAt?: string | null;
};

export default function SetupFacePage() {
  const { t, locale } = useTranslation();

  const [status, setStatus] = useState<FaceStatus | null>(null);
  const [consentGranted, setConsentGranted] = useState(false);
  const [enrollChallenge, setEnrollChallenge] = useState<string | null>(null);
  const [enrollGestures, setEnrollGestures] = useState<string[]>(["BLINK", "TURN_LEFT"]);
  const [poseChallengeId, setPoseChallengeId] = useState<string | null>(null);
  const [poseSteps, setPoseSteps] = useState<string[] | undefined>(undefined);
  const [attempt, setAttempt] = useState(0);
  const [enrolling, setEnrolling] = useState(false);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  useEffect(() => {
    loadFaceStatus();
  }, []);

  const loadFaceStatus = async () => {
    try {
      setStatus(await api.face.getStatus());
    } catch {
      setStatus({ enrolled: false });
    }
  };

  const depthEngine = status?.engineMode === DEPTH_ENGINE;
  const needsReenroll = !!status?.enrolled && depthEngine && status.modelVersion !== DEPTH_MODEL;

  const handleStartEnrollment = async () => {
    if (!consentGranted) {
      setError(t("face.setup.consentRequired"));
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
      setPoseChallengeId(resp.poseChallengeId ?? null);
      setPoseSteps(Array.isArray(resp.poseSteps) && resp.poseSteps.length > 0 ? resp.poseSteps : undefined);
      setAttempt((n) => n + 1);
      setEnrolling(true);
    } catch (err: any) {
      setError(describeFaceError(err, t));
    } finally {
      setLoading(false);
    }
  };

  const handleFaceCaptured = async (data: FaceCapture) => {
    if (!enrollChallenge) return;
    setLoading(true);
    setError(null);
    try {
      await api.face.completeEnrollment(
        data.kind === "frames"
          ? { challenge: enrollChallenge, policyVersion: "v1.0", poseChallengeId: poseChallengeId ?? undefined, frames: data.frames }
          : {
              challenge: enrollChallenge,
              policyVersion: "v1.0",
              templateVector: data.templateVector,
              livenessPassed: data.livenessPassed,
              qualityScore: data.qualityScore,
              activeGesturePayload: data.activeGesturePayload,
            }
      );
      setSuccess(t("face.enrolledOk"));
      setEnrolling(false);
      await loadFaceStatus();
    } catch (err: any) {
      setError(describeFaceError(err, t, poseSteps));
      setEnrolling(false);
    } finally {
      setLoading(false);
    }
  };

  const handleDeleteProfile = async () => {
    if (!confirm(t("face.setup.deleteConfirm"))) return;
    setError(null);
    try {
      await api.face.deleteProfile();
      setSuccess(t("face.setup.deleted"));
      await loadFaceStatus();
    } catch (err: any) {
      setError(err?.message || t("face.retry.UNKNOWN"));
    }
  };

  const enrolledDate =
    status?.enrolledAt &&
    new Date(status.enrolledAt).toLocaleDateString(locale === "en" ? "en-GB" : locale === "ru" ? "ru-RU" : "uz-UZ", {
      day: "numeric",
      month: "long",
      year: "numeric",
    });

  return (
    <div className="w-full">
      <header>
        <h1 className="text-3xl font-bold tracking-[-0.03em] text-fg">{t("face.title")}</h1>
        <p className="mt-2 max-w-2xl text-sm text-fg-muted">{t("face.subtitle")}</p>
      </header>

      <div className="mt-8 grid gap-6 xl:grid-cols-[1fr_280px]">
        <div className="space-y-6">
          {error && (
            <div className="alert alert-error" role="alert">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{error}</span>
            </div>
          )}
          {success && (
            <div className="alert alert-success" role="status">
              <CheckCircle2 className="h-4 w-4 shrink-0" />
              <span>{success}</span>
            </div>
          )}
          {needsReenroll && (
            <div className="alert alert-warning">
              <AlertCircle className="h-4 w-4 shrink-0" />
              <span>{t("face.retry.REENROLL")}</span>
            </div>
          )}

          {/* Status */}
          <section className="surface flex flex-col gap-4 rounded-2xl p-6 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-center gap-4">
              <div className="icon-tile h-11 w-11 text-fg">
                <ScanFace className="h-5 w-5" strokeWidth={1.75} />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-base font-bold text-fg">{t("face.setup.statusTitle")}</h2>
                  {status === null ? (
                    <span className="badge badge-neutral">…</span>
                  ) : status.enrolled ? (
                    <span className="badge badge-success">{t("face.setup.active")}</span>
                  ) : (
                    <span className="badge badge-neutral">{t("face.setup.notSetUp")}</span>
                  )}
                </div>
                <p className="mt-1 text-xs text-fg-subtle">
                  {status?.enrolled && enrolledDate ? `${t("face.setup.enrolledOn")} ${enrolledDate} · ` : ""}
                  {status?.engineMode ? (depthEngine ? t("face.scanner.depthCheck") : t("face.scanner.legacyCheck")) : ""}
                </p>
              </div>
            </div>

            {status?.enrolled && !enrolling && (
              <button onClick={handleDeleteProfile} className="btn btn-danger btn-sm">
                <Trash2 className="h-3.5 w-3.5" />
                {t("face.deleteProfile")}
              </button>
            )}
          </section>

          {/* Enrollment */}
          {!enrolling ? (
            <section className="surface rounded-2xl p-6 sm:p-8">
              <h2 className="text-lg font-bold text-fg">
                {status?.enrolled ? t("face.setup.reenrollTitle") : t("face.setup.enrollTitle")}
              </h2>
              <p className="mt-2 max-w-xl text-sm leading-relaxed text-fg-muted">{t("face.scanner.enrollHint")}</p>

              <label className="mt-6 flex cursor-pointer items-start gap-3 rounded-xl border border-line bg-surface-sunken p-4 text-sm">
                <input
                  type="checkbox"
                  checked={consentGranted}
                  onChange={(e) => setConsentGranted(e.target.checked)}
                  className="mt-0.5 h-4 w-4 shrink-0"
                />
                <span className="text-fg-muted">{t("face.setup.consent")}</span>
              </label>

              <button
                onClick={handleStartEnrollment}
                disabled={loading || !consentGranted}
                className="btn btn-primary mt-6"
              >
                {loading ? <RefreshCw className="h-4 w-4 animate-spin" /> : <ScanFace className="h-4 w-4" />}
                {t("face.setup.openCamera")}
              </button>
            </section>
          ) : (
            <section className="surface flex flex-col items-center rounded-2xl p-6 sm:p-8">
              <FaceCameraScanner
                key={attempt}
                mode="enroll"
                poseSteps={poseSteps}
                requiredGestures={enrollGestures}
                onCapture={handleFaceCaptured}
                isLoading={loading}
              />
              <button onClick={() => setEnrolling(false)} className="btn btn-ghost btn-sm mt-6">
                {t("face.setup.cancel")}
              </button>
            </section>
          )}
        </div>

        {/* How it works */}
        <aside className="h-fit rounded-2xl border border-line p-6">
          <p className="eyebrow">{t("face.setup.howTitle")}</p>
          <ol className="mt-5 space-y-5">
            {[Shuffle, Box, Lock].map((Icon, i) => (
              <li key={i} className="flex gap-3">
                <Icon className="mt-0.5 h-4 w-4 shrink-0 text-fg-subtle" strokeWidth={1.75} />
                <div>
                  <h3 className="text-sm font-semibold text-fg">{t(`face.setup.how.${i}.title`)}</h3>
                  <p className="mt-1 text-xs leading-relaxed text-fg-muted">{t(`face.setup.how.${i}.body`)}</p>
                </div>
              </li>
            ))}
          </ol>
          <p className="mt-6 border-t border-line pt-5 text-xs leading-relaxed text-fg-subtle">{t("face.setup.limits")}</p>
        </aside>
      </div>
    </div>
  );
}
