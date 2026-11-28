// SimpleWebAuthn browser client integration

import {
  startRegistration,
  startAuthentication,
  browserSupportsWebAuthn,
  platformAuthenticatorIsAvailable,
} from "@simplewebauthn/browser";

export async function isPasskeySupported(): Promise<boolean> {
  if (typeof window === "undefined") return false;
  try {
    const supports = browserSupportsWebAuthn();
    const platform = await platformAuthenticatorIsAvailable().catch(() => false);
    return supports;
  } catch {
    return false;
  }
}

export async function performPasskeyRegistration(optionsJSON: any) {
  try {
    const attResp = await startRegistration(optionsJSON);
    return attResp;
  } catch (error: any) {
    if (error.name === "NotAllowedError") {
      throw new Error("Passkey registration was cancelled or timed out by user.");
    }
    throw new Error(error.message || "Passkey registration failed.");
  }
}

export async function performPasskeyLogin(optionsJSON: any) {
  try {
    const asseResp = await startAuthentication(optionsJSON);
    return asseResp;
  } catch (error: any) {
    if (error.name === "NotAllowedError") {
      throw new Error("Passkey login was cancelled or timed out by user.");
    }
    throw new Error(error.message || "Passkey login failed.");
  }
}
