import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { authenticateWithPasskeyAndFace, createSampleWebhookReceiver } from "./app.mjs";

const require = createRequire(import.meta.url);
const { bufferToBase64Url, signWebhookPayload } = require("../../sdk/dist/index.js");

test("Sample app authenticates via Passkey + Face in <10 lines of SDK calls", async () => {
  const originalNavigator = globalThis.navigator;
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      credentials: {
        get: async () => ({
          id: "sample-cred",
          rawId: new Uint8Array([5, 6, 7]).buffer,
          type: "public-key",
          response: {
            clientDataJSON: new TextEncoder().encode('{"type":"webauthn.get"}').buffer,
            authenticatorData: new Uint8Array([1, 2, 3]).buffer,
            signature: new Uint8Array([4, 5, 6]).buffer,
            userHandle: null,
          },
        }),
      },
    },
  });

  try {
    const fakeFetch = async (url) => {
      if (url.endsWith("/passkeys/login/options")) {
        return new Response(
          JSON.stringify({ data: { challenge: bufferToBase64Url(new Uint8Array([1, 2, 3])), rpId: "localhost", allowCredentials: [] } }),
          { status: 200 }
        );
      }
      if (url.endsWith("/passkeys/login/verify")) {
        return new Response(
          JSON.stringify({ data: { accessToken: "pk-jwt", refreshToken: "rt", expiresInMs: 900000, user: { email: "bob@uz.dev" } } }),
          { status: 200 }
        );
      }
      if (url.endsWith("/face/verification/start")) {
        return new Response(JSON.stringify({ data: { challenge: "face-ch-1" } }), { status: 200 });
      }
      return new Response(
        JSON.stringify({ data: { accessToken: "fc-jwt", refreshToken: "rt2", expiresInMs: 900000, user: { email: "bob@uz.dev" } } }),
        { status: 200 }
      );
    };

    const result = await authenticateWithPasskeyAndFace({
      baseUrl: "http://localhost:8080/api/v1",
      projectId: "proj-sample",
      email: "bob@uz.dev",
      templateVector: [0.5, 0.25],
      fetchImpl: fakeFetch,
    });

    assert.equal(result.passkeySession.accessToken, "pk-jwt");
    assert.equal(result.faceSession.accessToken, "fc-jwt");
  } finally {
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: originalNavigator });
  }
});

test("Sample app HTTP webhook server accepts valid X-UMD-Signature and rejects forged requests", async () => {
  const secret = "whsec_sample_receiver_key_123456";
  const receivedEvents = [];
  const server = createSampleWebhookReceiver({
    webhookSecret: secret,
    onEvent: (evt) => receivedEvents.push(evt),
  });

  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  const address = server.address();
  const endpointUrl = `http://127.0.0.1:${address.port}/webhooks/umd`;

  try {
    const payload = JSON.stringify({ id: "evt_live_1", type: "passkey.registered", projectId: "proj-1", data: { email: "bob@uz.dev" } });
    const sig = signWebhookPayload(payload, secret);

    const okRes = await fetch(endpointUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-UMD-Signature": sig },
      body: payload,
    });
    assert.equal(okRes.status, 200);
    assert.equal(receivedEvents.length, 1);
    assert.equal(receivedEvents[0].type, "passkey.registered");

    const badRes = await fetch(endpointUrl, {
      method: "POST",
      headers: { "Content-Type": "application/json", "X-UMD-Signature": "t=1760000000,v1=" + "0".repeat(64) },
      body: payload,
    });
    assert.equal(badRes.status, 401);
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
