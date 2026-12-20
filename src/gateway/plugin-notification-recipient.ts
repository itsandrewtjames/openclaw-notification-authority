import { GATEWAY_OWNER_PROFILE_ID } from "../../packages/gateway-protocol/src/schema/user-profile-constants.js";
import { withCurrentDevicePairingSnapshot } from "../infra/device-pairing-worker.js";
import type { PairedDevice } from "../infra/device-pairing.types.js";
import { roleScopesAllow } from "../shared/operator-scope-compat.js";
import { prepareUserProfileCatalog } from "../state/user-profile-list.js";
import { isGatewayAuthPolicyCurrent } from "./auth-policy.js";
import {
  canSessionNotificationRecipientReceive,
  withNotificationSessionFacts,
} from "./notification-authority.js";
import { prepareDeviceTokenBindingLookup } from "./openclaw-id/device-token-binding.js";
import { prepareOpenClawIdTunnelPrincipalLookup } from "./openclaw-id/tunnel-principal.js";
import { resolveOperatorRoleAgents, resolveOperatorRolePolicy } from "./operator-role-policy.js";
import { READ_SCOPE } from "./operator-scopes.js";
import type { GatewayContextResolver } from "./server-methods/types.js";
import { currentPushDevice, pushDeviceClient } from "./web-push-authority.js";

export type SessionNotificationRecipient = {
  profileId: string;
  deviceId: string;
  sessionKey: string;
  agentId?: string;
};

function validBinding(params: SessionNotificationRecipient): boolean {
  return (
    typeof params?.profileId === "string" &&
    params.profileId.length > 0 &&
    params.profileId !== GATEWAY_OWNER_PROFILE_ID &&
    typeof params.deviceId === "string" &&
    /^[a-f0-9]{64}$/u.test(params.deviceId) &&
    typeof params.sessionKey === "string" &&
    params.sessionKey.length > 0 &&
    params.sessionKey.length <= 512
  );
}

export async function withAuthorizedSessionNotificationRecipient<T>(
  params: SessionNotificationRecipient,
  start: () => T | Promise<T>,
  resolveGatewayContext: GatewayContextResolver,
): Promise<T | undefined> {
  if (!validBinding(params)) {
    return undefined;
  }
  const context = resolveGatewayContext();
  if (!context) {
    return undefined;
  }
  const { getRuntimeConfig } = context;
  const { profileId, deviceId, sessionKey, agentId } = params;
  const [devicePeer, principal] = await Promise.all([
    prepareDeviceTokenBindingLookup(),
    prepareOpenClawIdTunnelPrincipalLookup(),
  ]);
  const profile = await prepareUserProfileCatalog();
  try {
    return await withNotificationSessionFacts(
      { getRuntimeConfig, sessionKeys: [sessionKey], agentId },
      async (facts) =>
        await withCurrentDevicePairingSnapshot(
          undefined,
          (paired: readonly PairedDevice[]) => ({
            start: () => {
              if (resolveGatewayContext() !== context) {
                return undefined;
              }
              const cfg = getRuntimeConfig();
              const device = paired.find((candidate) => candidate.deviceId === deviceId);
              const person = device?.tokens?.operator?.person;
              if (
                !person ||
                person.profileId !== profileId ||
                !person.authPolicy ||
                !isGatewayAuthPolicyCurrent(person.authPolicy, cfg) ||
                !roleScopesAllow({
                  role: "operator",
                  requestedScopes: [READ_SCOPE],
                  allowedScopes: person.deviceScopes,
                })
              ) {
                return undefined;
              }
              const target = currentPushDevice(
                { cfg, profile, principal, devicePeer, requiredScopes: [READ_SCOPE] },
                { deviceId, userProfileId: profileId },
                device,
              );
              if (
                !target ||
                target.userProfileId !== profileId ||
                (target.principal && target.principal.kind !== "member")
              ) {
                return undefined;
              }
              const client = pushDeviceClient(target, deviceId, "ios");
              const policy = resolveOperatorRolePolicy(client, cfg);
              const sessions = facts.read(cfg);
              const session = sessions.get(sessionKey)?.target;
              const allowedAgents = resolveOperatorRoleAgents(client, cfg);
              if (
                !policy ||
                policy.accessPolicyPlugin ||
                !session ||
                session.canonicalKey !== sessionKey ||
                (agentId !== undefined && session.agentId !== agentId) ||
                (allowedAgents && !allowedAgents.includes(session.agentId)) ||
                !canSessionNotificationRecipientReceive(
                  { cfg, sessions },
                  client,
                  sessionKey,
                  session.agentId,
                )
              ) {
                return undefined;
              }
              return start();
            },
          }),
          facts.publication(),
        ),
    );
  } finally {
    profile.release();
  }
}
