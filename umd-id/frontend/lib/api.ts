// UMD ID Frontend API Client with cookie persistence and error handling

const API_BASE = "/api/v1";

export interface ApiResponse<T = any> {
  success: boolean;
  message: string;
  data: T;
  timestamp: string;
}

export interface UserDto {
  id: string;
  email: string;
  phoneNumber?: string;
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

export interface RiskFactorDto {
  code: string;
  weight: number;
  severity: string;
  description: string;
}

export interface SecurityRiskAssessmentDto {
  currentRiskScore: number;
  currentRiskLevel: string;
  decision: string;
  policyMode: string;
  allowPasswordFallback: boolean;
  activeSessionCount: number;
  trustedDeviceCount: number;
  unrecognizedOrRevokedDeviceCount: number;
  passkeyCount: number;
  faceEnrolled: boolean;
  recentFailedLogins24h: number;
  recentHighRiskEvents: number;
  factors: RiskFactorDto[];
  recommendations: string[];
}

export function getStableDeviceFingerprint(): string {
  if (typeof window === "undefined") {
    return "ssr_web_client";
  }
  const key = "umd_device_fp";
  let fp = window.localStorage.getItem(key);
  if (!fp) {
    const rand = typeof crypto !== "undefined" && crypto.randomUUID
      ? crypto.randomUUID().replace(/-/g, "").slice(0, 16)
      : Math.random().toString(36).substring(2, 14);
    fp = `fp_${rand}`;
    window.localStorage.setItem(key, fp);
  }
  return fp;
}

export interface AuthResponse {
  accessToken: string;
  refreshToken: string;
  expiresInMs: number;
  user: UserDto;
}

/** Error envelope returned by the API: {status, error, message, timestamp, details?}. */
export class ApiError extends Error {
  constructor(
    public readonly status: number,
    message: string,
    public readonly code?: string,
    public readonly details?: Record<string, any>
  ) {
    super(message);
    this.name = "ApiError";
  }
}

async function request<T>(endpoint: string, options: RequestInit = {}): Promise<T> {
  const headers = new Headers(options.headers || {});
  if (!headers.has("Content-Type") && !(options.body instanceof FormData)) {
    headers.set("Content-Type", "application/json");
  }

  const response = await fetch(`${API_BASE}${endpoint}`, {
    ...options,
    headers,
    credentials: "include", // Always include HttpOnly cookies
  });

  const json = await response.json().catch(() => null);

  if (!response.ok) {
    throw new ApiError(
      response.status,
      json?.message || json?.error || `Request failed with status ${response.status}`,
      typeof json?.error === "string" ? json.error : undefined,
      json?.details ?? json?.validationErrors ?? undefined
    );
  }

  return (json?.data !== undefined ? json.data : json) as T;
}

export const api = {
  auth: {
    register: (body: any) => request<any>("/auth/register", { method: "POST", body: JSON.stringify(body) }),
    login: (body: any) => request<AuthResponse>("/auth/login", { method: "POST", body: JSON.stringify(body) }),
    logout: () => request<string>("/auth/logout", { method: "POST" }),
    refresh: () => request<AuthResponse>("/auth/refresh", { method: "POST" }),
    verifyEmail: (email: string, code: string) => request<string>("/auth/verify-email", { method: "POST", body: JSON.stringify({ email, code }) }),
    forgotPassword: (email: string) => request<any>("/auth/forgot-password", { method: "POST", body: JSON.stringify({ email }) }),
    resetPassword: (body: any) => request<string>("/auth/reset-password", { method: "POST", body: JSON.stringify(body) }),
  },
  users: {
    getMe: () => request<UserDto>("/users/me"),
    updateMe: (body: any) => request<UserDto>("/users/me", { method: "PATCH", body: JSON.stringify(body) }),
    deleteMe: () => request<string>("/users/me", { method: "DELETE" }),
  },
  passkeys: {
    getRegistrationOptions: () => request<any>("/passkeys/register/options", { method: "POST" }),
    verifyRegistration: (body: any) => request<any>("/passkeys/register/verify", { method: "POST", body: JSON.stringify(body) }),
    getLoginOptions: (email?: string) => request<any>("/passkeys/login/options", { method: "POST", body: JSON.stringify({ email }) }),
    verifyLogin: (body: any) => request<AuthResponse>("/passkeys/login/verify", { method: "POST", body: JSON.stringify(body) }),
    listPasskeys: () => request<any[]>("/passkeys"),
    revokePasskey: (id: string) => request<string>(`/passkeys/${id}`, { method: "DELETE" }),
    getPlaygroundConfig: () => request<any>("/passkeys/playground/config"),
    testPlaygroundRegistration: (body: any, dryRun = true) => request<any>(`/passkeys/playground/test-registration?dryRun=${dryRun}`, { method: "POST", body: JSON.stringify(body) }),
  },
  face: {
    startEnrollment: (policyVersion: string = "v1.0", consentGranted: boolean = true) =>
      request<any>("/face/enrollment/start", { method: "POST", body: JSON.stringify({ policyVersion, consentGranted }) }),
    completeEnrollment: (body: {
      challenge: string;
      policyVersion: string;
      poseChallengeId?: string;
      frames?: { step: number; image: string }[];
      templateVector?: number[];
      livenessPassed?: boolean;
      qualityScore?: number;
      activeGesturePayload?: any;
    }) =>
      request<string>("/face/enrollment/complete", { method: "POST", body: JSON.stringify(body) }),
    startVerification: (email: string) =>
      request<any>("/face/verification/start", { method: "POST", body: JSON.stringify({ email }) }),
    completeVerification: (body: {
      challenge: string;
      email: string;
      deviceFingerprint?: string;
      poseChallengeId?: string;
      frames?: { step: number; image: string }[];
      templateVector?: number[];
      livenessPassed?: boolean;
      activeGesturePayload?: any;
    }) =>
      request<AuthResponse>("/face/verification/complete", { method: "POST", body: JSON.stringify(body) }),
    /** Sign-in without an email: the account is found from the face. */
    startIdentification: () =>
      request<{ poseChallengeId: string; poseSteps: string[]; expiresIn: number }>(
        "/face/identification/start", { method: "POST", body: "{}" }),
    completeIdentification: (body: {
      poseChallengeId: string;
      frames: { step: number; image: string }[];
      deviceFingerprint?: string;
    }) =>
      request<AuthResponse>("/face/identification/complete", { method: "POST", body: JSON.stringify(body) }),
    testPlaygroundVerification: (body: { templateVector: number[]; customThreshold?: number; confidencePolicy?: string; livenessPassed: boolean }) =>
      request<{
        verified: boolean;
        matchScore: number;
        thresholdApplied: number;
        confidenceLevel: string;
        decisionOutcome: string;
        livenessPassed: boolean;
        message: string;
      }>("/face/playground/verify", { method: "POST", body: JSON.stringify(body) }),
    inspectRiskPlayground: (body: { templateVector: number[]; customThreshold?: number; confidencePolicy?: string; livenessPassed: boolean; simulationMode?: string }) =>
      request<{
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
      }>("/face/playground/risk-inspect", { method: "POST", body: JSON.stringify(body) }),
    getPlaygroundGateStatus: () =>
      request<{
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
      }>("/face/playground/gate-status"),
    getStatus: () => request<any>("/face/status"),
    deleteProfile: () => request<string>("/face/profile", { method: "DELETE" }),
  },
  security: {
    getOverview: (deviceFingerprint?: string) =>
      request<any>(
        deviceFingerprint
          ? `/security/overview?deviceFingerprint=${encodeURIComponent(deviceFingerprint)}`
          : "/security/overview"
      ),
    getRiskAssessment: (deviceFingerprint?: string) =>
      request<SecurityRiskAssessmentDto>(
        deviceFingerprint
          ? `/security/risk-assessment?deviceFingerprint=${encodeURIComponent(deviceFingerprint)}`
          : "/security/risk-assessment"
      ),
    getSessions: () => request<any[]>("/security/sessions"),
    revokeSession: (id: string) => request<string>(`/security/sessions/${id}`, { method: "DELETE" }),
    logoutAll: () => request<string>("/security/logout-all", { method: "POST" }),
    getDevices: () => request<any[]>("/security/devices"),
    trustDevice: (id: string) => request<any>(`/security/devices/${id}/trust`, { method: "POST" }),
    untrustDevice: (id: string) => request<any>(`/security/devices/${id}/untrust`, { method: "POST" }),
    revokeDevice: (id: string) => request<string>(`/security/devices/${id}`, { method: "DELETE" }),
    getLoginHistory: () => request<any[]>("/security/login-history"),
    getEvents: () => request<any[]>("/security/events"),
    getRecoveryStatus: () => request<any>("/security/recovery/status"),
    generateBackupCodes: () => request<any>("/security/recovery/backup-codes/generate", { method: "POST" }),
    initiateDeviceReplacement: (body: { targetPasskeyIdsToReplace?: string[]; reason?: string } = {}) =>
      request<any>("/security/recovery/device-replacement/initiate", { method: "POST", body: JSON.stringify(body) }),
    completeDeviceReplacement: (body: {
      ceremonyToken: string;
      passkeyRegistration: any;
      revokePasskeyIds?: string[];
      revokeOtherPasskeys?: boolean;
      deviceFingerprint?: string;
      deviceName?: string;
    }) => request<any>("/security/recovery/device-replacement/complete", { method: "POST", body: JSON.stringify(body) }),
  },
  recovery: {
    initiate: (body: {
      email: string;
      backupCode: string;
      deviceFingerprint?: string;
      deviceName?: string;
      untrustExistingDevices?: boolean;
      reason?: string;
    }) => request<any>("/auth/recovery/initiate", { method: "POST", body: JSON.stringify(body) }),
    completePasskey: (body: {
      ceremonyToken: string;
      passkeyRegistration: any;
      revokePasskeyIds?: string[];
      revokeOtherPasskeys?: boolean;
      deviceFingerprint?: string;
      deviceName?: string;
    }) => request<any>("/auth/recovery/complete-passkey", { method: "POST", body: JSON.stringify(body) }),
    completePassword: (body: {
      ceremonyToken: string;
      newPassword: string;
      deviceFingerprint?: string;
    }) => request<any>("/auth/recovery/complete-password", { method: "POST", body: JSON.stringify(body) }),
  },
  consent: {
    list: () => request<any[]>("/consent"),
    grant: (consentType: string, policyVersion: string, granted: boolean) =>
      request<any>("/consent", { method: "POST", body: JSON.stringify({ consentType, policyVersion, granted }) }),
    revoke: (id: string) => request<string>(`/consent/${id}`, { method: "DELETE" }),
  },
  organizations: {
    listMine: () => request<any[]>("/organizations"),
    create: (body: { name: string; slug: string; billingTier: string }) =>
      request<any>("/organizations", { method: "POST", body: JSON.stringify(body) }),
    getById: (id: string) => request<any>(`/organizations/${id}`),
    update: (id: string, body: { name: string; billingTier?: string; status?: string }) =>
      request<any>(`/organizations/${id}`, { method: "PUT", body: JSON.stringify(body) }),
    listMembers: (orgId: string) => request<any[]>(`/organizations/${orgId}/members`),
    inviteMember: (orgId: string, body: { email: string; role: string }) =>
      request<any>(`/organizations/${orgId}/members/invite`, { method: "POST", body: JSON.stringify(body) }),
    updateMemberRole: (orgId: string, userId: string, role: string) =>
      request<any>(`/organizations/${orgId}/members/${userId}`, { method: "PATCH", body: JSON.stringify({ role }) }),
    removeMember: (orgId: string, userId: string) =>
      request<void>(`/organizations/${orgId}/members/${userId}`, { method: "DELETE" }),
  },
  projects: {
    listByOrg: (orgId: string) => request<any[]>(`/projects/organization/${orgId}`),
    create: (body: { organizationId: string; name: string; identifier: string; environment: string }) =>
      request<any>("/projects", { method: "POST", body: JSON.stringify(body) }),
    update: (projectId: string, body: { name: string; environment?: string; status?: string }) =>
      request<any>(`/projects/${projectId}`, { method: "PUT", body: JSON.stringify(body) }),
    listCredentials: (projectId: string) => request<any[]>(`/projects/${projectId}/credentials`),
    createCredential: (projectId: string, name: string) =>
      request<any>(`/projects/${projectId}/credentials`, { method: "POST", body: JSON.stringify({ name }) }),
    rotateCredential: (projectId: string, credId: string) =>
      request<any>(`/projects/${projectId}/credentials/${credId}/rotate`, { method: "POST" }),
    revokeCredential: (projectId: string, credId: string) =>
      request<void>(`/projects/${projectId}/credentials/${credId}`, { method: "DELETE" }),
    getModules: (projectId: string) => request<any[]>(`/projects/${projectId}/modules`),
    toggleModule: (projectId: string, body: { moduleName: string; active: boolean; configJson?: string }) =>
      request<any>(`/projects/${projectId}/modules`, { method: "PUT", body: JSON.stringify(body) }),
    getPolicy: (projectId: string) => request<any>(`/projects/${projectId}/policy`),
    updatePolicy: (projectId: string, body: {
      policyMode: string;
      requireLiveness: boolean;
      allowPasswordFallback: boolean;
      lockoutThreshold: number;
      sessionDurationMinutes: number;
    }) => request<any>(`/projects/${projectId}/policy`, { method: "PUT", body: JSON.stringify(body) }),
    listOrigins: (projectId: string) => request<any[]>(`/projects/${projectId}/origins`),
    addOrigin: (projectId: string, body: { originUrl: string; isWildcardAllowed: boolean }) =>
      request<any>(`/projects/${projectId}/origins`, { method: "POST", body: JSON.stringify(body) }),
    deleteOrigin: (projectId: string, originId: string) =>
      request<void>(`/projects/${projectId}/origins/${originId}`, { method: "DELETE" }),
    getAnalytics: (projectId: string) => request<any>(`/projects/${projectId}/analytics`),
    revokeSession: (projectId: string, sessionId: string) =>
      request<void>(`/projects/${projectId}/sessions/${sessionId}`, { method: "DELETE" }),
  },
  developer: {
    listWebhooks: (projectId: string) => request<any[]>(`/developer/projects/${projectId}/webhooks`),
    createWebhook: (projectId: string, body: { url: string; description?: string; events: string[] }) =>
      request<any>(`/developer/projects/${projectId}/webhooks`, { method: "POST", body: JSON.stringify(body) }),
    updateWebhook: (projectId: string, webhookId: string, body: { url?: string; description?: string; events?: string[]; active?: boolean }) =>
      request<any>(`/developer/projects/${projectId}/webhooks/${webhookId}`, { method: "PATCH", body: JSON.stringify(body) }),
    rotateWebhookSecret: (projectId: string, webhookId: string) =>
      request<any>(`/developer/projects/${projectId}/webhooks/${webhookId}/rotate-secret`, { method: "POST" }),
    deleteWebhook: (projectId: string, webhookId: string) =>
      request<void>(`/developer/projects/${projectId}/webhooks/${webhookId}`, { method: "DELETE" }),
    sendTestWebhook: (projectId: string, body?: { webhookId?: string; eventType?: string; sampleData?: any }) =>
      request<any[]>(`/developer/projects/${projectId}/webhooks/test`, { method: "POST", body: JSON.stringify(body || {}) }),
    listDeliveries: (projectId: string) => request<any[]>(`/developer/projects/${projectId}/webhooks/deliveries`),
    getSdkSnippets: (projectId: string) => request<any>(`/developer/sdk-snippets/${projectId}`),
    verifySignature: (body: { payload: string; signatureHeader: string; secret: string; toleranceSeconds?: number }) =>
      request<any>("/developer/webhooks/verify-signature", { method: "POST", body: JSON.stringify(body) }),
    getOpenApiSpec: async () => {
      const res = await fetch("/v3/api-docs", { credentials: "include" });
      if (!res.ok) throw new Error(`Failed to load OpenAPI spec (${res.status})`);
      return res.json();
    },
  },
};
