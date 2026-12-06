import * as React from "react";
import { UmdClient } from "./client";
import {
  AuthSessionResult,
  FaceFrame,
  FaceLoginInput,
  FacePose,
  PasswordLoginInput,
  PasskeyDto,
  RegisterUserInput,
  UmdClientConfig,
  UmdUser,
} from "./types";

export interface UmdAuthContextValue {
  client: UmdClient;
  user: UmdUser | null;
  loading: boolean;
  error: string | null;
  clearError: () => void;
  loginWithPasskey: (email?: string) => Promise<AuthSessionResult>;
  registerPasskey: (deviceLabel?: string) => Promise<PasskeyDto>;
  loginWithFace: (input: FaceLoginInput) => Promise<AuthSessionResult>;
  loginWithPassword: (input: PasswordLoginInput) => Promise<AuthSessionResult>;
  register: (input: RegisterUserInput) => Promise<unknown>;
  logout: () => Promise<void>;
  refreshUser: () => Promise<UmdUser | null>;
}

const UmdAuthContext = React.createContext<UmdAuthContextValue | null>(null);

export interface UmdProviderProps extends UmdClientConfig {
  children: React.ReactNode;
  autoFetchUser?: boolean;
}

export function UmdProvider({ children, autoFetchUser = true, ...config }: UmdProviderProps) {
  const client = React.useMemo(
    () => new UmdClient(config),
    [config.baseUrl, config.projectId, config.apiKey, config.accessToken]
  );

  const [user, setUser] = React.useState<UmdUser | null>(null);
  const [loading, setLoading] = React.useState<boolean>(autoFetchUser);
  const [error, setError] = React.useState<string | null>(null);

  const refreshUser = React.useCallback(async () => {
    try {
      const me = await client.getMe();
      setUser(me);
      return me;
    } catch {
      setUser(null);
      return null;
    } finally {
      setLoading(false);
    }
  }, [client]);

  React.useEffect(() => {
    if (autoFetchUser) {
      refreshUser();
    }
  }, [autoFetchUser, refreshUser]);

  const runAuthAction = React.useCallback(
    async <T,>(fn: () => Promise<T>): Promise<T> => {
      setError(null);
      try {
        return await fn();
      } catch (err: any) {
        setError(err?.message || "UMD ID operation failed");
        throw err;
      }
    },
    []
  );

  const loginWithPasskey = React.useCallback(
    (email?: string) =>
      runAuthAction(async () => {
        const res = await client.loginWithPasskey(email);
        setUser(res.user);
        return res;
      }),
    [client, runAuthAction]
  );

  const registerPasskey = React.useCallback(
    (deviceLabel?: string) =>
      runAuthAction(async () => {
        const res = await client.registerPasskey(deviceLabel);
        await refreshUser();
        return res;
      }),
    [client, runAuthAction, refreshUser]
  );

  const loginWithFace = React.useCallback(
    (input: FaceLoginInput) =>
      runAuthAction(async () => {
        const res = await client.loginWithFace(input);
        setUser(res.user);
        return res;
      }),
    [client, runAuthAction]
  );

  const loginWithPassword = React.useCallback(
    (input: PasswordLoginInput) =>
      runAuthAction(async () => {
        const res = await client.login(input);
        setUser(res.user);
        return res;
      }),
    [client, runAuthAction]
  );

  const register = React.useCallback(
    (input: RegisterUserInput) => runAuthAction(() => client.register(input)),
    [client, runAuthAction]
  );

  const logout = React.useCallback(async () => {
    await client.logout().catch(() => undefined);
    setUser(null);
  }, [client]);

  const value: UmdAuthContextValue = {
    client,
    user,
    loading,
    error,
    clearError: () => setError(null),
    loginWithPasskey,
    registerPasskey,
    loginWithFace,
    loginWithPassword,
    register,
    logout,
    refreshUser,
  };

  return React.createElement(UmdAuthContext.Provider, { value }, children);
}

export function useUmdAuth(): UmdAuthContextValue {
  const ctx = React.useContext(UmdAuthContext);
  if (!ctx) {
    throw new Error("useUmdAuth must be used inside <UmdProvider>");
  }
  return ctx;
}

export interface PasskeySignInButtonProps {
  email?: string;
  label?: string;
  className?: string;
  onSuccess?: (session: AuthSessionResult) => void;
  onError?: (err: Error) => void;
}

export function PasskeySignInButton({
  email,
  label = "Sign in with Passkey",
  className,
  onSuccess,
  onError,
}: PasskeySignInButtonProps) {
  const { loginWithPasskey } = useUmdAuth();
  const [busy, setBusy] = React.useState(false);

  const handleClick = async () => {
    setBusy(true);
    try {
      const session = await loginWithPasskey(email);
      onSuccess?.(session);
    } catch (err: any) {
      onError?.(err);
    } finally {
      setBusy(false);
    }
  };

  return React.createElement(
    "button",
    { type: "button", disabled: busy, onClick: handleClick, className },
    busy ? "Verifying Passkey..." : label
  );
}

export interface FaceAuthTriggerProps {
  email: string;
  /**
   * Show the poses to the person in order and return the captured frames
   * (1-3 unmirrored JPEGs per step, `step` = index into `poseSteps`).
   */
  capture: (poseSteps: FacePose[]) => Promise<FaceFrame[]>;
  label?: string;
  className?: string;
  onSuccess?: (session: AuthSessionResult) => void;
  onError?: (err: Error) => void;
}

export function FaceAuthTrigger({
  email,
  capture,
  label = "Sign in with face",
  className,
  onSuccess,
  onError,
}: FaceAuthTriggerProps) {
  const { client, refreshUser } = useUmdAuth();
  const [busy, setBusy] = React.useState(false);

  const handleClick = async () => {
    setBusy(true);
    try {
      const start = await client.startFaceLogin(email);
      if (!start.poseChallengeId || !start.poseSteps) {
        throw new Error("The 3D face engine is not enabled for this project");
      }
      const frames = await capture(start.poseSteps);
      const session = await client.completeFaceLogin({
        email,
        challenge: start.challenge,
        poseChallengeId: start.poseChallengeId,
        frames,
      });
      await refreshUser().catch(() => undefined);
      onSuccess?.(session);
    } catch (err: any) {
      onError?.(err);
    } finally {
      setBusy(false);
    }
  };

  return React.createElement(
    "button",
    { type: "button", disabled: busy, onClick: handleClick, className },
    busy ? "Checking…" : label
  );
}
