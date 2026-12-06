import {
  AuthSessionResult,
  FaceChallenge,
  FaceEnrollmentCompleteInput,
  FaceLoginCompleteInput,
  FaceEnrollmentInput,
  FaceLoginInput,
  PasskeyDto,
  PasswordLoginInput,
  RegisterUserInput,
  UmdClientConfig,
  UmdUser,
  WebhookEndpointSummary,
} from "./types";
import { createBrowserPasskeyCredential, getBrowserPasskeyAssertion } from "./webauthn";

/**
 * Error returned by the API. `code` is stable (for example FACE_RETRY, FACE_LIVENESS_FAILED,
 * FACE_REENROLL_REQUIRED); `details` carries extra fields such as the face `reason` and `step`.
 */
export class UmdApiError extends Error {
  readonly status: number;
  readonly code?: string;
  readonly details?: Record<string, unknown>;

  constructor(message: string, status: number, code?: string, details?: Record<string, unknown>) {
    super(message);
    this.name = "UmdApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export class UmdClient {
  private readonly baseUrl: string;
  private readonly projectId: string;
  private readonly apiKey?: string;
  private readonly fetchImpl: typeof fetch;
  private accessToken?: string;
  private deviceFingerprint?: string;

  constructor(config: UmdClientConfig) {
    if (!config.baseUrl) throw new Error("UmdClient requires baseUrl");
    if (!config.projectId) throw new Error("UmdClient requires projectId");
    this.baseUrl = config.baseUrl.replace(/\/+$/, "");
    this.projectId = config.projectId;
    this.apiKey = config.apiKey;
    this.accessToken = config.accessToken;
    this.deviceFingerprint = config.deviceFingerprint;
    this.fetchImpl = config.fetchImpl ?? globalThis.fetch.bind(globalThis);
  }

  setAccessToken(token?: string): void {
    this.accessToken = token;
  }

  getAccessToken(): string | undefined {
    return this.accessToken;
  }

  async request<T>(path: string, init: RequestInit = {}): Promise<T> {
    const headers = new Headers(init.headers || {});
    if (!headers.has("Content-Type") && !(init.body instanceof FormData)) {
      headers.set("Content-Type", "application/json");
    }
    headers.set("X-Project-ID", this.projectId);
    if (this.apiKey) {
      headers.set("X-API-Key", this.apiKey);
    }
    if (this.accessToken && !headers.has("Authorization")) {
      headers.set("Authorization", `Bearer ${this.accessToken}`);
    }

    const res = await this.fetchImpl(`${this.baseUrl}${path}`, {
      ...init,
      headers,
      credentials: "include",
    });

    const body = await res.json().catch(() => null);
    if (!res.ok) {
      throw new UmdApiError(
        body?.message || body?.error || `UMD ID API request failed (${res.status})`,
        res.status,
        typeof body?.error === "string" ? body.error : undefined,
        body?.details ?? body?.validationErrors ?? undefined
      );
    }
    return (body?.data !== undefined ? body.data : body) as T;
  }

  // --- Core Authentication ---
  async register(input: RegisterUserInput): Promise<unknown> {
    return this.request("/auth/register", {
      method: "POST",
      body: JSON.stringify({
        firstName: input.firstName,
        lastName: input.lastName,
        email: input.email,
        phoneNumber: input.phoneNumber,
        password: input.password,
        confirmPassword: input.confirmPassword ?? input.password,
        consentTerms: input.consentTerms ?? input.biometricConsent ?? true,
        preferredLanguage: input.preferredLanguage ?? "en",
      }),
    });
  }

  async login(input: PasswordLoginInput): Promise<AuthSessionResult> {
    const identifier = input.identifier ?? input.email;
    if (!identifier) {
      throw new Error("UmdClient.login requires identifier or email");
    }
    const session = await this.request<AuthSessionResult>("/auth/login", {
      method: "POST",
      body: JSON.stringify({
        identifier,
        password: input.password,
        deviceName: input.deviceName,
        deviceFingerprint: input.deviceFingerprint ?? this.deviceFingerprint,
      }),
    });
    if (session?.accessToken) {
      this.accessToken = session.accessToken;
    }
    return session;
  }

  async refresh(refreshToken?: string): Promise<AuthSessionResult> {
    const session = await this.request<AuthSessionResult>("/auth/refresh", {
      method: "POST",
      body: JSON.stringify(refreshToken ? { refreshToken } : {}),
    });
    if (session?.accessToken) {
      this.accessToken = session.accessToken;
    }
    return session;
  }

  async logout(): Promise<void> {
    await this.request("/auth/logout", { method: "POST" });
    this.accessToken = undefined;
  }

  async getMe(): Promise<UmdUser> {
    return this.request<UmdUser>("/users/me");
  }

  // --- UMD Passkeys (<10 line WebAuthn ceremony wrappers) ---
  async registerPasskey(deviceLabel = "Passkey Device"): Promise<PasskeyDto> {
    const options = await this.request<any>("/passkeys/register/options", { method: "POST" });
    const attestation = await createBrowserPasskeyCredential(options);
    return this.request<PasskeyDto>("/passkeys/register/verify", {
      method: "POST",
      body: JSON.stringify({ ...attestation, deviceLabel }),
    });
  }

  async loginWithPasskey(email?: string): Promise<AuthSessionResult> {
    const options = await this.request<any>("/passkeys/login/options", {
      method: "POST",
      body: JSON.stringify({ email }),
    });
    const assertion = await getBrowserPasskeyAssertion(options);
    const session = await this.request<AuthSessionResult>("/passkeys/login/verify", {
      method: "POST",
      body: JSON.stringify({
        ...assertion,
        email,
        deviceFingerprint: this.deviceFingerprint,
      }),
    });
    if (session?.accessToken) {
      this.accessToken = session.accessToken;
    }
    return session;
  }

  async listPasskeys(): Promise<PasskeyDto[]> {
    return this.request<PasskeyDto[]>("/passkeys");
  }

  // --- Face verification with 3D liveness ---
  //
  // 1. start: the server returns a random order of head poses.
  // 2. capture: show each pose to the person and grab 1-3 unmirrored JPEG frames per step.
  // 3. complete: send the frames. The server checks depth, texture and identity.

  async startFaceEnrollment(options: { policyVersion?: string; consentGranted?: boolean } = {}): Promise<FaceChallenge> {
    return this.request<FaceChallenge>("/face/enrollment/start", {
      method: "POST",
      body: JSON.stringify({
        policyVersion: options.policyVersion ?? "v1.0",
        consentGranted: options.consentGranted ?? true,
      }),
    });
  }

  async completeFaceEnrollment(input: FaceEnrollmentCompleteInput): Promise<string> {
    return this.request<string>("/face/enrollment/complete", {
      method: "POST",
      body: JSON.stringify({
        challenge: input.challenge,
        poseChallengeId: input.poseChallengeId,
        frames: input.frames,
        policyVersion: input.policyVersion ?? "v1.0",
      }),
    });
  }

  async startFaceLogin(email: string): Promise<FaceChallenge> {
    return this.request<FaceChallenge>("/face/verification/start", {
      method: "POST",
      body: JSON.stringify({ email }),
    });
  }

  async completeFaceLogin(input: FaceLoginCompleteInput): Promise<AuthSessionResult> {
    const session = await this.request<AuthSessionResult>("/face/verification/complete", {
      method: "POST",
      body: JSON.stringify({
        challenge: input.challenge,
        email: input.email,
        poseChallengeId: input.poseChallengeId,
        frames: input.frames,
        deviceFingerprint: input.deviceFingerprint ?? this.deviceFingerprint,
      }),
    });
    if (session?.accessToken) {
      this.accessToken = session.accessToken;
    }
    return session;
  }

  /** @deprecated Rejected when the 3D liveness engine is enabled; use startFaceEnrollment + completeFaceEnrollment. */
  async enrollFace(input: FaceEnrollmentInput): Promise<string> {
    let challenge = input.challenge;
    if (!challenge) {
      const start = await this.request<{ challenge: string }>("/face/enrollment/start", {
        method: "POST",
        body: JSON.stringify({
          policyVersion: input.policyVersion ?? "v1.0",
          consentGranted: input.consentGranted ?? true,
        }),
      });
      challenge = start.challenge;
    }
    return this.request<string>("/face/enrollment/complete", {
      method: "POST",
      body: JSON.stringify({
        challenge,
        templateVector: input.templateVector,
        livenessPassed: input.livenessPassed ?? true,
        qualityScore: input.qualityScore ?? 0.95,
        policyVersion: input.policyVersion ?? "v1.0",
        activeGesturePayload: input.activeGesturePayload ?? null,
      }),
    });
  }

  /** @deprecated Rejected when the 3D liveness engine is enabled; use startFaceLogin + completeFaceLogin. */
  async loginWithFace(input: FaceLoginInput): Promise<AuthSessionResult> {
    let challenge = input.challenge;
    if (!challenge) {
      const start = await this.request<{ challenge: string }>("/face/verification/start", {
        method: "POST",
        body: JSON.stringify({ email: input.email }),
      });
      challenge = start.challenge;
    }

    const session = await this.request<AuthSessionResult>("/face/verification/complete", {
      method: "POST",
      body: JSON.stringify({
        challenge,
        email: input.email,
        templateVector: input.templateVector,
        livenessPassed: input.livenessPassed ?? true,
        deviceFingerprint: input.deviceFingerprint ?? this.deviceFingerprint,
        activeGesturePayload: input.activeGesturePayload ?? null,
      }),
    });
    if (session?.accessToken) {
      this.accessToken = session.accessToken;
    }
    return session;
  }

  async getFaceStatus(): Promise<any> {
    return this.request("/face/status");
  }

  // --- Developer Webhooks API ---
  async listWebhooks(): Promise<WebhookEndpointSummary[]> {
    return this.request<WebhookEndpointSummary[]>(`/developer/projects/${encodeURIComponent(this.projectId)}/webhooks`);
  }

  async createWebhook(input: { url: string; description?: string; events: string[] }): Promise<any> {
    return this.request(`/developer/projects/${encodeURIComponent(this.projectId)}/webhooks`, {
      method: "POST",
      body: JSON.stringify(input),
    });
  }

  async sendTestWebhook(webhookId?: string): Promise<any[]> {
    return this.request<any[]>(`/developer/projects/${encodeURIComponent(this.projectId)}/webhooks/test`, {
      method: "POST",
      body: JSON.stringify(webhookId ? { webhookId } : {}),
    });
  }
}
