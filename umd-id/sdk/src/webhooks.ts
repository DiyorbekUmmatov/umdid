import * as nodeCrypto from "crypto";
import { VerifyWebhookSignatureOptions, WebhookEventEnvelope } from "./types";

const DEFAULT_TOLERANCE_SECONDS = 300;

function parseSignatureHeader(signatureHeader: string): { timestamp: number; v1: string } | null {
  if (!signatureHeader || typeof signatureHeader !== "string") {
    return null;
  }
  let timestamp: number | null = null;
  let v1: string | null = null;
  for (const part of signatureHeader.split(",")) {
    const trimmed = part.trim();
    if (trimmed.startsWith("t=")) {
      const parsed = Number(trimmed.slice(2));
      if (!Number.isFinite(parsed)) {
        return null;
      }
      timestamp = Math.trunc(parsed);
    } else if (trimmed.startsWith("v1=")) {
      v1 = trimmed.slice(3).toLowerCase();
    }
  }
  if (timestamp === null || !v1 || !/^[0-9a-f]{64}$/.test(v1)) {
    return null;
  }
  return { timestamp, v1 };
}

/**
 * Verifies a UMD ID `X-UMD-Signature` HMAC-SHA256 header (`t=<epoch>,v1=<hex>`) in constant time.
 * Safe for Node.js backend webhook receivers (Express, Next.js Route Handlers, NestJS, etc.).
 */
export function verifyWebhookSignature(options: VerifyWebhookSignatureOptions): boolean {
  const { payload, signatureHeader, secret, toleranceSeconds = DEFAULT_TOLERANCE_SECONDS, nowEpochSeconds } = options;
  if (!secret || typeof payload !== "string") {
    return false;
  }
  const parsed = parseSignatureHeader(signatureHeader);
  if (!parsed) {
    return false;
  }

  if (toleranceSeconds > 0) {
    const now = nowEpochSeconds ?? Math.floor(Date.now() / 1000);
    if (Math.abs(now - parsed.timestamp) > toleranceSeconds) {
      return false;
    }
  }

  const signedContent = `${parsed.timestamp}.${payload}`;
  const expectedHex = nodeCrypto.createHmac("sha256", secret).update(signedContent, "utf8").digest("hex");

  const expectedBuf = Buffer.from(expectedHex, "hex");
  const providedBuf = Buffer.from(parsed.v1, "hex");
  if (expectedBuf.length !== providedBuf.length) {
    return false;
  }
  return nodeCrypto.timingSafeEqual(expectedBuf, providedBuf);
}

/**
 * Verifies the signature and parses the strongly typed UMD webhook event envelope.
 * Throws if the HMAC signature or replay window is invalid.
 */
export function verifyAndParseWebhookEvent<T = Record<string, unknown>>(
  options: VerifyWebhookSignatureOptions
): WebhookEventEnvelope<T> {
  if (!verifyWebhookSignature(options)) {
    throw new Error("Invalid X-UMD-Signature webhook HMAC verification failed");
  }
  return JSON.parse(options.payload) as WebhookEventEnvelope<T>;
}

/**
 * Computes an `X-UMD-Signature` header (`t=<epoch>,v1=<hex>`) using HMAC-SHA256.
 * Useful for local integration testing of downstream receivers.
 */
export function signWebhookPayload(payload: string, secret: string, epochSeconds?: number): string {
  const ts = epochSeconds ?? Math.floor(Date.now() / 1000);
  const sig = nodeCrypto.createHmac("sha256", secret).update(`${ts}.${payload}`, "utf8").digest("hex");
  return `t=${ts},v1=${sig}`;
}
