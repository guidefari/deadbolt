import { expect, test } from "bun:test";
import { handle, type EncryptedPreview, type Operation, type Target } from "../src/protocol";
import { apply, type Registration } from "../src/route";
import { send } from "../src/apns";

const route = "ab".repeat(32);
const envelope = "a".repeat(1526);
const target = { token: "cd".repeat(32), environment: "sandbox" } satisfies Target;

test("a preview is an opaque, bounded payload, never a plaintext description", async () => {
  const operations: Operation[] = [];
  async function post(preview: unknown) {
    return handle(new Request("https://relay.example/v1/wake", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ routing_id: route, expires_unix: 1090, preview }),
    }), async (_, operation) => {
      operations.push(operation);
      return 204;
    });
  }
  expect((await post(envelope)).status).toBe(204);
  expect(operations).toEqual([{
    kind: "wake", expires: 1090,
    preview: { routing_id: route, expires_unix: 1090, envelope },
  }]);
  for (const invalid of ["OpenCode in oss/gbfm", "x".repeat(1527), null, {}, 42]) {
    expect((await post(invalid)).status).toBe(400);
  }
  expect(operations.length).toBe(1);
});

test("the route forwards but does not persist preview ciphertext", async () => {
  let stored: Registration = { hash: new ArrayBuffer(32), target, nextWake: 0 };
  const preview = { routing_id: route, expires_unix: 1090, envelope };
  const delivered: EncryptedPreview[] = [];
  expect(await apply(() => stored, next => { stored = next; },
    { kind: "wake", expires: 1090, preview }, 1000,
    async (_, __, received) => {
      if (received) delivered.push(received);
      return 204;
    })).toBe(204);
  expect(delivered).toEqual([preview]);
  expect(JSON.stringify(stored)).not.toContain(envelope);
});

test("APNs gets a mutable notification with ciphertext and no plaintext context", async () => {
  const key = await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"]);
  const der = Buffer.from(await crypto.subtle.exportKey("pkcs8", key.privateKey)).toString("base64");
  const env = {
    APNS_MODE: "send", APNS_TOPIC: "test.preview", APNS_TEAM_ID: "test", APNS_KEY_ID: "test",
    APNS_PRIVATE_KEY: `-----BEGIN PRIVATE KEY-----\n${der}\n-----END PRIVATE KEY-----`,
  };
  let body: unknown;
  const transport: typeof fetch = Object.assign(async (_input: string | URL | Request, init?: RequestInit) => {
    body = JSON.parse(String(init?.body));
    return new Response(null, { status: 200 });
  }, { preconnect: fetch.preconnect });
  const preview = { routing_id: route, expires_unix: 1090, envelope };
  expect(await send(env, target, 1090, transport, preview)).toBe(204);
  expect(body).toEqual({
    aps: {
      alert: { title: "Deadbolt", body: "A device is asking for a secret" },
      category: "DEADBOLT_APPROVAL",
      "mutable-content": 1,
    },
    deadbolt_preview: preview,
  });
});
