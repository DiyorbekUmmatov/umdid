export interface UmdClientConfig {
  /** Base API URL of your UMD ID deployment (e.g. "http://localhost:8080/api/v1") */
  baseUrl: string;
  /** Target UMD ID Project UUID or unique project slug identifier */
  projectId: string;
  /** Optional server-side API key (`umdid_live_...`) for backend integrations */
  apiKey?: string;
  /** Optional explicit bearer access token if not relying on HttpOnly cookies */
  accessToken?: string;
  /** Optional device fingerprint identifier */
  deviceFingerprint?: string;
  /** Optional fetch implementation override (for SSR / custom runtimes / tests) */
  fetchImpl?: typeof fetch;
}

export interface ApiEnvelope<T> {
  success: boolean;
  message: string;
  data: T;
  timestamp: string;
  error?: string;
}

export interface UmdUser {
  id: string;
  email: string;
  phoneNumber?: string | null;
  firstName: string;
  lastName: string;
  preferredLanguage: string;
  timezone: string;
  emailVerified: boolean;
  phoneVerified: boolean;
  hasPasskeys: boolean;
  hasFaceEnrolled: boolean;
  createdAt: string;
}

export interface AuthSessionResult {
  accessToken: string;
  refreshToken: string;
  expiresInMs: number;
  user: UmdUser;
}

export interface RegisterUserInput {
  email: string;
  password: string;
  confirmPassword?: string;
  firstName: string;
  lastName: string;
  phoneNumber?: string;
  preferredLanguage?: "en" | "uz" | "ru";
  consentTerms?: boolean;
  biometricConsent?: boolean;
}

export interface PasswordLoginInput {
  /** Email or phone identifier */
  identifier?: string;
  /** Alias for identifier */
  email?: string;
  password: string;
  deviceName?: string;
  deviceFingerprint?: string;
}

/** Head pose the person is asked to hold, in the order the server chose. */
export type FacePose = "CENTER" | "LEFT" | "RIGHT" | "UP" | "DOWN";

/** One camera frame: an unmirrored JPEG (base64 or data URL) captured during pose step `step`. */
export interface FaceFrame {
  step: number;
  image: string;
}

/** Returned by `startFaceEnrollment` / `startFaceLogin`: show `poseSteps` in order, then capture frames. */
export interface FaceChallenge {
  challenge: string;
  /** Present when the 3D liveness engine is enabled. */
  poseChallengeId?: string;
  poseSteps?: FacePose[];
  timeoutSeconds?: number;
}

export interface FaceLoginCompleteInput {
  email: string;
  challenge: string;
  poseChallengeId: string;
  /** 1-3 frames per pose step. */
  frames: FaceFrame[];
  deviceFingerprint?: string;
}

export interface FaceEnrollmentCompleteInput {
  challenge: string;
  poseChallengeId: string;
  frames: FaceFrame[];
  policyVersion?: string;
}

/**
 * @deprecated Browser-computed templates are rejected when the 3D liveness engine is enabled.
 * Use `startFaceLogin` + `completeFaceLogin` with camera frames.
 */
export interface FaceLoginInput {
  email: string;
  templateVector: number[];
  challenge?: string;
  activeGesturePayload?: Record<string, unknown>;
  livenessPassed?: boolean;
  deviceFingerprint?: string;
}

/** @deprecated Use `startFaceEnrollment` + `completeFaceEnrollment` with camera frames. */
export interface FaceEnrollmentInput {
  templateVector: number[];
  consentGranted?: boolean;
  policyVersion?: string;
  qualityScore?: number;
  challenge?: string;
  activeGesturePayload?: Record<string, unknown>;
  livenessPassed?: boolean;
}

export interface PasskeyDto {
  id: string;
  credentialId: string;
  deviceLabel: string;
  aaguid?: string;
  userVerified: boolean;
  backedUp: boolean;
  createdAt: string;
}

export interface WebhookEndpointSummary {
  id: string;
  projectId: string;
  url: string;
  description?: string | null;
  events: string[];
  secretPrefix: string;
  active: boolean;
  lastDeliveryStatus?: number | null;
  lastDeliveredAt?: string | null;
  createdAt: string;
}

export interface WebhookEventEnvelope<T = Record<string, unknown>> {
  id: string;
  type: string;
  projectId: string;
  createdAt: string;
  data: T;
}

export interface VerifyWebhookSignatureOptions {
  /** Exact raw request body string received by your webhook handler */
  payload: string;
  /** Value of the `X-UMD-Signature` header (`t=<epoch>,v1=<hex>`) */
  signatureHeader: string;
  /** Webhook signing secret (`whsec_...`) */
  secret: string;
  /** Allowed clock skew in seconds (default: 300; set 0 to skip age check) */
  toleranceSeconds?: number;
  /** Optional current epoch override in seconds (primarily for deterministic tests) */
  nowEpochSeconds?: number;
}
