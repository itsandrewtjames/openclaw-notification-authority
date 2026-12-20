import { beforeEach, expect, it, vi } from "vitest";
import type { OpenClawConfig } from "../config/types.openclaw.js";
import type { PairedDevice } from "../infra/device-pairing.types.js";
import { captureGatewayAuthPolicy } from "./auth-policy.js";
import { withAuthorizedSessionNotificationRecipient } from "./plugin-notification-recipient.js";
import type { GatewayRequestContext } from "./server-methods/types.js";
import type { PreparedSessionMutationFacts } from "./session-sharing-target.types.js";

const state = vi.hoisted(() => ({
  paired: [] as PairedDevice[],
  facts: undefined as PreparedSessionMutationFacts | undefined,
  profilePresent: true,
  assignedRole: "member",
  publish: vi.fn(),
}));

vi.mock("../infra/device-pairing-worker.js", async (original) => {
  const { pairingSnapshot } = await import("./event-web-push.recipients.test-support.js");
  return {
    ...(await original<typeof import("../infra/device-pairing-worker.js")>()),
    withCurrentDevicePairingSnapshot: pairingSnapshot(() => state.paired),
  };
});
vi.mock("../state/user-profile-list.js", async (original) => ({
  ...(await original<typeof import("../state/user-profile-list.js")>()),
  prepareUserProfileCatalog: async () => ({
    readCurrentIdentity: (profileId: string) =>
      state.profilePresent
        ? { profileId, role: state.assignedRole, aliases: new Set([profileId]) }
        : undefined,
    release: () => {},
  }),
}));
vi.mock("./session-sharing-preparation.js", async (original) => ({
  ...(await original<typeof import("./session-sharing-preparation.js")>()),
  prepareSessionMutationFacts: async () => ({
    prepareRead: async () => state.publish(),
    readCurrent: () => state.facts ?? { target: null, membership: new Set<string>() },
    release: () => {},
  }),
}));

const profileId = "member-profile";
const deviceId = "a".repeat(64);
const sessionKey = "agent:main:shared-fixture";
const request = { profileId, deviceId, sessionKey };

function config(): OpenClawConfig {
  return {
    gateway: {
      auth: {
        mode: "trusted-proxy",
        trustedProxy: { userHeader: "x-synthetic-user", allowUsers: ["member@example.test"] },
      },
      roles: {
        default: "member",
        definitions: {
          member: {
            scopes: ["operator.read"],
            agents: ["main"],
            sessions: { others: "invited" },
          },
          revoked: { scopes: [], agents: [], sessions: { others: "none" } },
        },
      },
    },
  };
}

function paired(cfg: OpenClawConfig): PairedDevice {
  return {
    deviceId,
    publicKey: "synthetic-public-key",
    roles: ["operator"],
    approvedScopes: ["operator.read"],
    createdAtMs: 1,
    approvedAtMs: 1,
    tokens: {
      operator: {
        role: "operator",
        token: "synthetic-token",
        scopes: ["operator.read"],
        createdAtMs: 1,
        person: {
          profileId,
          deviceScopes: ["operator.read"],
          authPolicy: captureGatewayAuthPolicy(cfg, {
            role: "operator",
            authMethod: "trusted-proxy",
            verifiedIdentity: "member@example.test",
          }),
        },
      },
    },
  };
}

function session(member: boolean): PreparedSessionMutationFacts {
  return {
    target: {
      agentId: "main",
      canonicalKey: sessionKey,
      storePath: "/synthetic/sessions.sqlite",
      storeKey: sessionKey,
      storeKeys: [sessionKey],
      entry: {
        sessionId: "synthetic-session",
        updatedAt: 1,
        visibility: "shared",
        createdActor: { type: "human", source: "profile", id: "another-profile" },
      },
    },
    membership: new Set(member ? [profileId] : []),
  };
}

function setup() {
  let cfg = config();
  const context = { getRuntimeConfig: () => cfg };
  let current = true;
  state.paired = [paired(cfg)];
  state.facts = session(true);
  const start = vi.fn(() => "sent");
  return {
    start,
    updateConfig: (next: OpenClawConfig) => {
      cfg = next;
    },
    retire: () => {
      current = false;
    },
    send: () =>
      withAuthorizedSessionNotificationRecipient(request, start, () =>
        current ? (context as GatewayRequestContext) : undefined,
      ),
  };
}

beforeEach(() => {
  state.profilePresent = true;
  state.assignedRole = "member";
  state.publish.mockReset();
});

it("starts delivery only for a permitted session and current bound device", async () => {
  const fixture = setup();
  expect(await fixture.send()).toBe("sent");
  expect(fixture.start).toHaveBeenCalledOnce();
});

it.each([
  "foreign session",
  "missing session",
  "foreign agent",
  "missing binding",
  "wrong binding",
  "revoked device",
  "removed device",
  "missing profile",
  "revoked role",
  "narrowed device scope",
  "changed authentication",
  "retired gateway",
])("denies %s", async (condition) => {
  const fixture = setup();
  const device = state.paired[0];
  const operator = device.tokens!.operator;
  switch (condition) {
    case "foreign session":
      state.facts = session(false);
      break;
    case "missing session":
      state.facts = undefined;
      break;
    case "foreign agent":
      fixture.updateConfig({
        gateway: {
          ...config().gateway,
          roles: {
            default: "member",
            definitions: {
              member: {
                scopes: ["operator.read"],
                agents: ["other"],
                sessions: { others: "invited" },
              },
            },
          },
        },
      });
      break;
    case "missing binding":
      delete operator.person;
      break;
    case "wrong binding":
      operator.person!.profileId = "other-profile";
      break;
    case "revoked device":
      operator.revokedAtMs = 2;
      break;
    case "removed device":
      state.paired = [];
      break;
    case "missing profile":
      state.profilePresent = false;
      break;
    case "revoked role":
      state.assignedRole = "revoked";
      break;
    case "narrowed device scope":
      operator.person!.deviceScopes = [];
      break;
    case "changed authentication":
      fixture.updateConfig({
        gateway: { ...config().gateway, auth: { mode: "token", token: "synthetic" } },
      });
      break;
    case "retired gateway":
      state.publish.mockImplementation(fixture.retire);
      break;
  }
  expect(await fixture.send()).toBeUndefined();
  expect(fixture.start).not.toHaveBeenCalled();
});
