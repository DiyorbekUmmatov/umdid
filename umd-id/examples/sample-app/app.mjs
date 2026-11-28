import http from "node:http";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const { UmdClient, verifyAndParseWebhookEvent } = require("../../sdk/dist/index.js");

/**
 * <10-line client integration with @umd-id/sdk for Passkeys & Face Authentication.
 */
export async function authenticateWithPasskeyAndFace({ baseUrl, projectId, email, templateVector, fetchImpl }) {
  const umd = new UmdClient({ baseUrl, projectId, fetchImpl });
  const passkeySession = await umd.loginWithPasskey(email);
  const faceSession = templateVector
    ? await umd.loginWithFace({ email, templateVector })
    : null;
  return { passkeySession, faceSession };
}

/**
 * Sample external backend HTTP handler verifying incoming UMD ID HMAC-SHA256 webhooks.
 */
export function createSampleWebhookReceiver({ webhookSecret, onEvent }) {
  return http.createServer((req, res) => {
    if (req.method !== "POST" || req.url !== "/webhooks/umd") {
      res.writeHead(404).end("Not Found");
      return;
    }

    const chunks = [];
    req.on("data", (chunk) => chunks.push(chunk));
    req.on("end", () => {
      const rawBody = Buffer.concat(chunks).toString("utf8");
      const sigHeader = String(req.headers["x-umd-signature"] || "");
      try {
        const event = verifyAndParseWebhookEvent({
          payload: rawBody,
          signatureHeader: sigHeader,
          secret: webhookSecret,
          toleranceSeconds: 300,
        });
        onEvent?.(event);
        res.writeHead(200, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ received: true, eventId: event.id, type: event.type }));
      } catch {
        res.writeHead(401, { "Content-Type": "application/json" });
        res.end(JSON.stringify({ received: false, error: "Invalid HMAC signature" }));
      }
    });
  });
}
