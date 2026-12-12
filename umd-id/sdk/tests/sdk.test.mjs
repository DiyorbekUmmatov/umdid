import test from "node:test";
import assert from "node:assert/strict";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
const {
  UmdClient,
  bufferToBase64Url,
  base64UrlToBuffer,
  verifyWebhookSignature,
  verifyAndParseWebhookEvent,
  signWebhookPayload,
} = require("../dist/index.js");

test("Base64URL round-trip conversion preserves raw bytes", () => {
  const original = new Uint8Array([0, 15, 255, 128, 64, 33, 10]);
  const encoded = bufferToBase64Url(original);
  assert.ok(!encoded.includes("+") && !encoded.includes("/") && !encoded.includes("="));
  const decoded = new Uint8Array(base64UrlToBuffer(encoded));
  assert.deepEqual(decoded, original);
});

test("UmdClient loginWithFace sends X-Project-ID and executes start + complete cleanly (<10 lines)", async () => {
  const calls = [];
  const fakeFetch = async (url, init) => {
    calls.push({ url, method: init.method, headers: Object.fromEntries(init.headers.entries()), body: JSON.parse(init.body) });
    if (url.endsWith("/face/verification/start")) {
      return new Response(JSON.stringify({ success: true, data: { challenge: "face-chal-123", timeoutSeconds: 60 } }), { status: 200 });
    }
    return new Response(
      JSON.stringify({
        success: true,
        data: {
          accessToken: "jwt-access-token-1",
          refreshToken: "refresh-token-1",
          expiresInMs: 900000,
          user: { id: "u-1", email: "alice@acme.uz", firstName: "Alice", lastName: "Umd" },
        },
      }),
      { status: 200 }
    );
  };

  const umd = new UmdClient({
    baseUrl: "http://localhost:8080/api/v1",
    projectId: "proj-acme-1",
    apiKey: "umdid_live_secret123",
    fetchImpl: fakeFetch,
  });

  const session = await umd.loginWithFace({
    email: "alice@acme.uz",
    templateVector: [0.1, 0.2, 0.3],
  });

  assert.equal(session.user.email, "alice@acme.uz");
  assert.equal(umd.getAccessToken(), "jwt-access-token-1");
  assert.equal(calls.length, 2);
  assert.equal(calls[0].headers["x-project-id"], "proj-acme-1");
  assert.equal(calls[0].headers["x-api-key"], "umdid_live_secret123");
  assert.equal(calls[1].body.challenge, "face-chal-123");
});

test("UmdClient loginWithPasskey orchestrates WebAuthn assertion ceremony end-to-end", async () => {
  const originalNavigator = globalThis.navigator;
  Object.defineProperty(globalThis, "navigator", {
    configurable: true,
    value: {
      credentials: {
        get: async ({ publicKey }) => {
          assert.ok(publicKey.challenge instanceof ArrayBuffer);
          assert.equal(publicKey.rpId, "localhost");
          return {
            id: "cred-abc",
            rawId: new Uint8Array([1, 2, 3, 4]).buffer,
            type: "public-key",
            response: {
              clientDataJSON: new TextEncoder().encode('{"type":"webauthn.get"}').buffer,
              authenticatorData: new Uint8Array([10, 20, 30]).buffer,
              signature: new Uint8Array([40, 50, 60]).buffer,
              userHandle: null,
            },
            getClientExtensionResults: () => ({}),
          };
        },
      },
    },
  });

  try {
    const fakeFetch = async (url, init) => {
      if (url.endsWith("/passkeys/login/options")) {
        return new Response(
          JSON.stringify({
            success: true,
            data: {
              challenge: bufferToBase64Url(new Uint8Array([9, 8, 7, 6])),
              rpId: "localhost",
              userVerification: "preferred",
              allowCredentials: [{ type: "public-key", id: bufferToBase64Url(new Uint8Array([1, 2, 3, 4])) }],
            },
          }),
          { status: 200 }
        );
      }
      const parsedBody = JSON.parse(init.body);
      assert.equal(parsedBody.id, "cred-abc");
      assert.equal(parsedBody.email, "alice@acme.uz");
      return new Response(
        JSON.stringify({
          success: true,
          data: { accessToken: "passkey-jwt", refreshToken: "rt-1", expiresInMs: 900000, user: { id: "u-1", email: "alice@acme.uz" } },
        }),
        { status: 200 }
      );
    };

    const umd = new UmdClient({ baseUrl: "http://localhost:8080/api/v1", projectId: "proj-1", fetchImpl: fakeFetch });
    const session = await umd.loginWithPasskey("alice@acme.uz");
    assert.equal(session.accessToken, "passkey-jwt");
  } finally {
    Object.defineProperty(globalThis, "navigator", { configurable: true, value: originalNavigator });
  }
});

test("Webhook HMAC-SHA256 signing & constant-time replay-safe verification", () => {
  const secret = "whsec_test_super_secret_key_987654";
  const payload = JSON.stringify({ id: "evt_1", type: "auth.login.succeeded", data: { email: "alice@acme.uz" } });
  const now = 1_760_000_000;
  const sigHeader = signWebhookPayload(payload, secret, now);

  assert.equal(verifyWebhookSignature({ payload, signatureHeader: sigHeader, secret, toleranceSeconds: 300, nowEpochSeconds: now + 30 }), true);
  const evt = verifyAndParseWebhookEvent({ payload, signatureHeader: sigHeader, secret, toleranceSeconds: 300, nowEpochSeconds: now + 30 });
  assert.equal(evt.type, "auth.login.succeeded");

  // Tampered payload fails
  assert.equal(verifyWebhookSignature({ payload: payload + " ", signatureHeader: sigHeader, secret, nowEpochSeconds: now + 30 }), false);
  // Stale replay (>300s) fails
  assert.equal(verifyWebhookSignature({ payload, signatureHeader: sigHeader, secret, toleranceSeconds: 300, nowEpochSeconds: now + 601 }), false);
  // Wrong secret fails
  assert.equal(verifyWebhookSignature({ payload, signatureHeader: sigHeader, secret: "whsec_wrong", nowEpochSeconds: now + 30 }), false);
});

test("UmdClient register and login serialize exact backend LoginRequest/RegisterRequest fields", async () => {
  const captured = [];
  const umd = new UmdClient({
    baseUrl: "http://localhost:8080/api/v1",
    projectId: "proj-1",
    fetchImpl: async (url, init) => {
      captured.push({ url, body: JSON.parse(init.body) });
      return new Response(JSON.stringify({ data: { accessToken: "t1", refreshToken: "r1", expiresInMs: 900000, user: { email: "u@umd.uz" } } }), { status: 200 });
    },
  });
  await umd.register({ email: "u@umd.uz", password: "StrongPass!123", firstName: "Umd", lastName: "User" });
  await umd.login({ email: "u@umd.uz", password: "StrongPass!123" });
  assert.equal(captured[0].body.confirmPassword, "StrongPass!123");
  assert.equal(captured[0].body.consentTerms, true);
  assert.equal(captured[1].body.identifier, "u@umd.uz");
});

test("Face sign-in with 3D liveness: start returns poses, complete sends frames", async () => {
  const calls = [];
  const fakeFetch = async (url, init) => {
    calls.push({ url, body: JSON.parse(init.body) });
    if (url.endsWith("/face/verification/start")) {
      return new Response(
        JSON.stringify({ data: { challenge: "c-1", poseChallengeId: "p-1", poseSteps: ["CENTER", "LEFT", "UP"] } }),
        { status: 200 }
      );
    }
    return new Response(JSON.stringify({ data: { accessToken: "jwt-2", user: { email: "bob@acme.uz" } } }), { status: 200 });
  };
  const umd = new UmdClient({ baseUrl: "http://x/api/v1", projectId: "p", fetchImpl: fakeFetch });

  const start = await umd.startFaceLogin("bob@acme.uz");
  assert.deepEqual(start.poseSteps, ["CENTER", "LEFT", "UP"]);
  const frames = start.poseSteps.map((_, step) => ({ step, image: "data:image/jpeg;base64,AAAA" }));
  const session = await umd.completeFaceLogin({ email: "bob@acme.uz", challenge: start.challenge, poseChallengeId: start.poseChallengeId, frames });

  assert.equal(session.accessToken, "jwt-2");
  assert.equal(umd.getAccessToken(), "jwt-2");
  assert.equal(calls[1].body.poseChallengeId, "p-1");
  assert.equal(calls[1].body.frames.length, 3);
  assert.equal(calls[1].body.templateVector, undefined);
});

test("UmdApiError exposes the error code and face retry details", async () => {
  const fakeFetch = async () =>
    new Response(
      JSON.stringify({ status: 422, error: "FACE_RETRY", message: "try again", details: { reason: "POSE_NOT_REACHED", step: 2 } }),
      { status: 422 }
    );
  const umd = new UmdClient({ baseUrl: "http://x/api/v1", projectId: "p", fetchImpl: fakeFetch });
  await assert.rejects(
    umd.completeFaceLogin({ email: "a@b.uz", challenge: "c", poseChallengeId: "p", frames: [] }),
    (err) => err.name === "UmdApiError" && err.status === 422 && err.code === "FACE_RETRY" && err.details.step === 2
  );
});
