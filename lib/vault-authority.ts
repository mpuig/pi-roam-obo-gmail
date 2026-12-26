// Local Chord server contract for obo.vault's VaultAuthority (zero npm cross-dependency).
// Matches obo.vault's served contract so obo.gmail can request short-lived JIT bearer tokens on the same host.

import { arr, bool, int, method, obj, oneOf, opt, plugin, str } from "@earendil-works/pi-roam/v1";

export const VaultAuthority = plugin("obo.vault").local("authority", {
	version: 1,
	params: {},
	members: {
		listConnections: method(
			obj({ provider: opt(oneOf("google", "github")) }),
			arr(
				obj({
					id: str(),
					provider: oneOf("google", "github"),
					account: str(),
					allowedScopes: arr(str()),
					allowedRepos: arr(str()),
					allowDraftOnly: bool(),
					status: oneOf("active", "paused", "revoked"),
				}),
			),
		),
		selectConnection: method(
			obj({
				provider: oneOf("google", "github"),
				requiredScope: str({ max: 128 }),
				requiredRepo: opt(str({ max: 201 })),
				connectionId: opt(str({ max: 64 })),
			}),
			obj({ connectionId: str() }),
		),
		consumeJitBearer: method(
			obj({
				connectionId: opt(str({ max: 64 })),
				assignmentId: str({ max: 128 }),
				provider: oneOf("google", "github"),
				requiredScope: str({ max: 128 }),
				requiredRepo: opt(str({ max: 201 })),
				host: str({ max: 255 }),
				path: str({ max: 512 }),
				ttlMs: opt(int({ min: 1, max: 1_800_000 })),
			}),
			obj({
				connectionId: str(),
				grantId: str(),
				bearerToken: str(),
				expiresAt: int(),
			}),
		),
	},
});
