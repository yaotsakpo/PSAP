/**
 * Derive the channel context. The verified flag comes from the
 * transport's own authentication result, never from message content.
 */
export function channelFor(auth) {
    const channelId = auth.verified
        ? `chan:${auth.kind}-verified/${auth.principal}`
        : `chan:${auth.kind}-unverified/${auth.principal}`;
    return {
        principalId: `principal:${auth.kind}/${auth.principal}`,
        channelId,
        trustDomain: auth.trustDomain,
    };
}
/** The unauthenticated agent plane: any agent can write here, and it
 *  can only ever produce PROPOSING (no capability binds it). */
export function agentSelfChannel(trustDomain) {
    return {
        principalId: "principal:agent",
        channelId: "chan:agent-self",
        trustDomain,
    };
}
