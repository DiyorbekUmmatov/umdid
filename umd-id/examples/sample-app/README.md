# UMD ID Sample Integration App (`@umd-id/sdk`)

Demonstrates integrating **UMD Passkeys**, **1:1 Face Recognition**, and **HMAC-SHA256 Webhook Verification** into an external application in under 10 lines of code.

## Quickstart (< 10 lines)

```ts
import { UmdClient } from "@umd-id/sdk";

const umd = new UmdClient({
  baseUrl: "http://localhost:8080/api/v1",
  projectId: "<YOUR_PROJECT_UUID>",
});

const passkeySession = await umd.loginWithPasskey("alice@company.uz");
const faceSession = await umd.loginWithFace({ email: "alice@company.uz", templateVector });
```

## Webhook Verification (`X-UMD-Signature`)

```ts
import { verifyAndParseWebhookEvent } from "@umd-id/sdk/webhooks";

const event = verifyAndParseWebhookEvent({
  payload: rawBodyString,
  signatureHeader: req.headers["x-umd-signature"],
  secret: process.env.UMD_WEBHOOK_SECRET,
});
```

## Run Automated Integration Check

```bash
npm test
```
