// The obo.gmail server facet: serves GmailAttentionRequest and GmailWatchKind with atomic per-watch state,
// obo.vault JIT bearer resolution, native server Inbox alerts, and a model-free periodic watch scheduler.
// Rule checks run with `persistLatest: false` and never fabricate an all-clear when credentials or slots are missing.

import {
	type Ctx,
	defineFacet,
	type IdOf,
	int,
	obj,
	type PiRoamPrincipal,
	str,
	ThingPlace,
	type WorkspaceId,
} from "@earendil-works/pi-roam/v1";
import { switchesValue } from "@earendil-works/pi-roam/v1/harness";
import { raiseAsServer, serveRequestTypes, Things, thingServer } from "@earendil-works/pi-roam/v1/server";
import { serveToolSwitches } from "@earendil-works/pi-roam/v1/server/harness";
import {
	GMAIL_SWITCHES,
	GmailAttentionRequest,
	GmailToolsKind,
	GmailWatchKind,
	WatchStatusSchema,
} from "./contract.ts";
import {
	checkGmail,
	GMAIL_API_HOST,
	GMAIL_MESSAGES_PATH,
	GMAIL_REQUIRED_SCOPE,
	type GmailTokenProvider,
	runGmailRuleCheck,
} from "./lib/gmail-client.ts";
import {
	clampWindowHours,
	createMailSnapshotStore,
	DEFAULT_WINDOW_HOURS,
	defaultLatestSnapshotPath,
} from "./lib/mail-store.ts";
import { VaultAuthority } from "./lib/vault-authority.ts";
import { gmailPlugin } from "./plugin.ts";

const MIN_INTERVAL_MINUTES = 15;
const MAX_INTERVAL_MINUTES = 1440;
const VAULT_READY_TIMEOUT_MS = 500;
const DEFAULT_SCHEDULE_TICK_MS = 60_000;

const WatchStateSchema = obj({
	label: str(),
	senderContains: str(),
	subjectContains: str(),
	maxWindowHours: int(),
	connectionId: str(),
	intervalMinutes: int(),
	lastCheckedAt: int(),
	matchedCount: int(),
	coverageGap: str(),
	status: WatchStatusSchema,
});

type WatchStateValue = {
	readonly label: string;
	readonly senderContains: string;
	readonly subjectContains: string;
	readonly maxWindowHours: number;
	readonly connectionId: string;
	readonly intervalMinutes: number;
	readonly lastCheckedAt: number;
	readonly matchedCount: number;
	readonly coverageGap: string;
	readonly status: "idle" | "attention" | "coverage-gap";
};

const DEFAULT_WATCH_STATE: WatchStateValue = {
	label: "Inbox",
	senderContains: "",
	subjectContains: "",
	maxWindowHours: DEFAULT_WINDOW_HOURS,
	connectionId: "",
	intervalMinutes: 0,
	lastCheckedAt: 0,
	matchedCount: 0,
	coverageGap: "",
	status: "idle",
};

function normalizeIntervalMinutes(value: number | undefined): number {
	if (typeof value !== "number" || !Number.isFinite(value)) return 0;
	const floored = Math.floor(value);
	if (floored <= 0) return 0;
	return Math.max(MIN_INTERVAL_MINUTES, Math.min(MAX_INTERVAL_MINUTES, floored));
}

/** Stored rule configuration and honest read-only check status for one Gmail watch. */
const WatchState = gmailPlugin.thingValue(GmailWatchKind, "state", {
	version: 2,
	schema: WatchStateSchema,
	empty: DEFAULT_WATCH_STATE,
	migrate: (old): WatchStateValue => {
		const prev =
			typeof old === "object" && old !== null && !Array.isArray(old) ? (old as Record<string, unknown>) : {};
		const status: WatchStateValue["status"] =
			prev.status === "idle" || prev.status === "attention" || prev.status === "coverage-gap"
				? prev.status
				: DEFAULT_WATCH_STATE.status;
		return {
			label: typeof prev.label === "string" ? prev.label : DEFAULT_WATCH_STATE.label,
			senderContains:
				typeof prev.senderContains === "string" ? prev.senderContains : DEFAULT_WATCH_STATE.senderContains,
			subjectContains:
				typeof prev.subjectContains === "string" ? prev.subjectContains : DEFAULT_WATCH_STATE.subjectContains,
			maxWindowHours:
				typeof prev.maxWindowHours === "number"
					? clampWindowHours(prev.maxWindowHours)
					: DEFAULT_WATCH_STATE.maxWindowHours,
			connectionId: typeof prev.connectionId === "string" ? prev.connectionId : DEFAULT_WATCH_STATE.connectionId,
			intervalMinutes:
				typeof prev.intervalMinutes === "number"
					? normalizeIntervalMinutes(prev.intervalMinutes)
					: DEFAULT_WATCH_STATE.intervalMinutes,
			lastCheckedAt: typeof prev.lastCheckedAt === "number" ? prev.lastCheckedAt : DEFAULT_WATCH_STATE.lastCheckedAt,
			matchedCount: typeof prev.matchedCount === "number" ? prev.matchedCount : DEFAULT_WATCH_STATE.matchedCount,
			coverageGap: typeof prev.coverageGap === "string" ? prev.coverageGap : DEFAULT_WATCH_STATE.coverageGap,
			status,
		};
	},
});

/** The Gmail agent tools' switches, a value per thing (`switchesValue`). */
const GmailSwitches = gmailPlugin.thingValue(GmailToolsKind, "switches", switchesValue(GMAIL_SWITCHES));

export type GmailServerOptions = {
	readonly fetch?: typeof fetch;
	readonly now?: () => number;
	readonly snapshotPath?: string | (() => string);
	readonly scheduleTickMs?: number;
};

async function resolveVaultBearer(
	ctx: Ctx<PiRoamPrincipal>,
	assignmentId: string,
	connectionId: string,
): Promise<{ readonly connectionId: string; readonly bearerToken: string; readonly expiresAt: number } | undefined> {
	try {
		const vault = await ctx.get(VaultAuthority, {}, { readyTimeout: VAULT_READY_TIMEOUT_MS });
		const granted = await vault.consumeJitBearer(
			{
				...(connectionId ? { connectionId } : {}),
				assignmentId,
				provider: "google",
				requiredScope: GMAIL_REQUIRED_SCOPE,
				host: GMAIL_API_HOST,
				path: GMAIL_MESSAGES_PATH,
			},
			ctx,
		);
		if (!granted.bearerToken) return undefined;
		return {
			connectionId: granted.connectionId,
			bearerToken: granted.bearerToken,
			expiresAt: granted.expiresAt,
		};
	} catch {
		return undefined;
	}
}

function createVaultTokenProvider(
	ctx: Ctx<PiRoamPrincipal>,
	assignmentId: string,
	configuredConnectionId: string,
	now: () => number,
): GmailTokenProvider {
	let cached: { readonly bearerToken: string; readonly expiresAt: number } | undefined;
	let failed = false;

	return async () => {
		if (failed) return undefined;
		if (cached && now() < cached.expiresAt) {
			return cached.bearerToken;
		}
		const granted = await resolveVaultBearer(ctx, assignmentId, configuredConnectionId);
		if (!granted) {
			failed = true;
			cached = undefined;
			return undefined;
		}
		cached = { bearerToken: granted.bearerToken, expiresAt: granted.expiresAt };
		return granted.bearerToken;
	};
}

async function resolveWatchWorkspace(
	thing: IdOf<typeof GmailWatchKind>,
	fallbackWorkspace: WorkspaceId,
	ctx: Ctx<PiRoamPrincipal>,
): Promise<WorkspaceId> {
	try {
		const place = await ctx.get(ThingPlace, { thing });
		const live = place.workspace.value;
		if (live) return live;
	} catch {
		// Fall back to the workspace the watch is held in when ThingPlace is unavailable for this caller.
	}
	return fallbackWorkspace;
}

async function raiseWatchAttention(
	thing: IdOf<typeof GmailWatchKind>,
	fallbackWorkspace: WorkspaceId,
	watchLabel: string,
	status: "attention" | "coverage-gap",
	matchedCount: number,
	coverageGap: string,
	checkedAt: number,
	slotKey: string,
	ctx: Ctx<PiRoamPrincipal>,
): Promise<void> {
	try {
		const targetWorkspace = await resolveWatchWorkspace(thing, fallbackWorkspace, ctx);
		const things = await ctx.get(Things, {});
		const cleanLabel = watchLabel.trim().slice(0, 64) || "Inbox";
		const cleanGap = coverageGap.trim().slice(0, 400);
		const why =
			status === "coverage-gap"
				? `Gmail coverage gap (${cleanLabel}): ${cleanGap || "Check incomplete"}`
				: `Gmail attention (${cleanLabel}): ${matchedCount} matching message(s)`;
		await raiseAsServer(
			things,
			GmailAttentionRequest,
			{
				workspace: targetWorkspace,
				input: {
					watchLabel: cleanLabel,
					status,
					matchedCount: Math.max(0, Math.min(25, matchedCount)),
					coverageGap: cleanGap,
					checkedAt: Math.max(0, Math.floor(checkedAt)),
				},
				why,
				by: { kind: "plugin", plugin: gmailPlugin.name, name: `Gmail Watch: ${cleanLabel}` },
				key: `gmail-alert:${thing}:${status}:${slotKey}`,
			},
			ctx,
		);
	} catch {
		// Alert delivery must never block watch state recording if the workspace/Inbox is unavailable.
	}
}

export function createGmailServerFacet({
	fetch: fetcher = fetch,
	now = Date.now,
	snapshotPath = defaultLatestSnapshotPath,
	scheduleTickMs = DEFAULT_SCHEDULE_TICK_MS,
}: GmailServerOptions = {}) {
	const snapshotStore = createMailSnapshotStore(snapshotPath);
	const runningChecks = new Set<string>();
	const boundedTickMs = Math.max(10, Math.floor(scheduleTickMs));

	return defineFacet((host, self) => {
		serveRequestTypes(self, [GmailAttentionRequest]);
		serveToolSwitches(host, GmailToolsKind, GMAIL_SWITCHES, GmailSwitches);
		thingServer(host, GmailWatchKind, {
			values: [WatchState],
			implement: ({ thing, workspace, self }) => {
				const state = WatchState.at(self, thing);
				let wakeWaiter: ((reason: "wake" | "abort") => void) | undefined;

				const wakeScheduler = () => {
					const resolve = wakeWaiter;
					wakeWaiter = undefined;
					resolve?.("wake");
				};

				const waitForSchedule = (
					delayMs: number | undefined,
					signal: AbortSignal | undefined,
				): Promise<"timeout" | "wake" | "abort"> => {
					if (signal?.aborted) return Promise.resolve("abort");
					return new Promise((resolve) => {
						let timer: ReturnType<typeof setTimeout> | undefined;
						const finish = (outcome: "timeout" | "wake" | "abort") => {
							if (timer !== undefined) clearTimeout(timer);
							signal?.removeEventListener("abort", onAbort);
							if (wakeWaiter === onWake) wakeWaiter = undefined;
							resolve(outcome);
						};
						const onAbort = () => finish("abort");
						const onWake = (reason: "wake" | "abort") => finish(reason);
						wakeWaiter = onWake;
						signal?.addEventListener("abort", onAbort, { once: true });
						if (delayMs !== undefined) {
							timer = setTimeout(() => finish("timeout"), Math.max(1, delayMs));
							timer.unref?.();
						}
					});
				};

				const executeWatchCheck = async (
					ctx: Ctx<PiRoamPrincipal>,
					{ persistLatest }: { readonly persistLatest: boolean },
				): Promise<null> => {
					if (runningChecks.has(thing)) return null;
					runningChecks.add(thing);
					try {
						const current = state.value.value;
						const intervalMs =
							current.intervalMinutes >= MIN_INTERVAL_MINUTES ? current.intervalMinutes * 60_000 : 0;
						const elapsedMs = current.lastCheckedAt > 0 ? Math.max(0, now() - current.lastCheckedAt) : 0;
						const missedWindow = intervalMs > 0 && current.lastCheckedAt > 0 && elapsedMs >= intervalMs * 2;

						const assignmentId = `${persistLatest ? "gmail-snapshot" : "gmail-watch"}-${thing}`;
						const effectiveConnectionId = current.connectionId || `watch-${thing}`;
						const tokenProvider = createVaultTokenProvider(ctx, assignmentId, current.connectionId, now);
						const rule = {
							label: current.label,
							senderContains: current.senderContains,
							subjectContains: current.subjectContains,
							maxWindowHours: current.maxWindowHours,
						};

						const result = persistLatest
							? await checkGmail({
									connectionId: effectiveConnectionId,
									assignmentId,
									windowHours: current.maxWindowHours,
									rule,
									tokenProvider,
									store: snapshotStore,
									persistLatest: true,
									now,
									fetch: fetcher,
									signal: ctx.abortSignal,
								})
							: await runGmailRuleCheck({
									connectionId: effectiveConnectionId,
									assignmentId,
									rule,
									tokenProvider,
									now,
									fetch: fetcher,
									signal: ctx.abortSignal,
								});

						const missedNotice = missedWindow
							? `Missed scheduled check window (${Math.floor(elapsedMs / 60_000)}m since last check; expected every ${current.intervalMinutes}m).`
							: "";
						const combinedCoverageGap =
							missedNotice.length > 0
								? result.coverageGap.length > 0
									? `${missedNotice} ${result.coverageGap}`.slice(0, 400)
									: missedNotice.slice(0, 400)
								: result.coverageGap.slice(0, 400);
						const effectiveStatus: "idle" | "attention" | "coverage-gap" =
							combinedCoverageGap.length > 0 ? "coverage-gap" : result.status;

						if (
							effectiveStatus === "coverage-gap" ||
							(effectiveStatus === "attention" && result.matchedCount > 0)
						) {
							const slotMs = intervalMs > 0 ? intervalMs : 60_000;
							const slotKey = String(Math.floor(result.checkedAt / slotMs));
							await raiseWatchAttention(
								thing,
								workspace,
								current.label,
								effectiveStatus,
								result.matchedCount,
								combinedCoverageGap,
								result.checkedAt,
								slotKey,
								ctx,
							);
						}

						await state.update(
							(latest) => ({
								...latest,
								lastCheckedAt: result.checkedAt,
								matchedCount: result.matchedCount,
								coverageGap: combinedCoverageGap,
								status: effectiveStatus,
							}),
							ctx,
						);
						return null;
					} finally {
						runningChecks.delete(thing);
					}
				};

				self.on(state.value, () => {
					wakeScheduler();
				});

				self.onLive(async (ctx) => {
					let armedAt: number | undefined;
					while (!ctx.abortSignal?.aborted) {
						const current = state.value.value;
						if (current.intervalMinutes < MIN_INTERVAL_MINUTES) {
							armedAt = undefined;
							const outcome = await waitForSchedule(undefined, ctx.abortSignal);
							if (outcome === "abort") break;
							continue;
						}

						const intervalMs = current.intervalMinutes * 60_000;
						if (current.lastCheckedAt === 0 && armedAt === undefined) {
							armedAt = now();
						}
						const baseline = current.lastCheckedAt > 0 ? current.lastCheckedAt : (armedAt ?? now());
						const elapsed = now() - baseline;
						if (elapsed >= intervalMs) {
							armedAt = undefined;
							await executeWatchCheck(ctx, { persistLatest: false });
							continue;
						}
						const outcome = await waitForSchedule(Math.min(intervalMs - elapsed, boundedTickMs), ctx.abortSignal);
						if (outcome === "abort") break;
					}
				});

				return {
					label: () => self.derive([state.value], ([current]) => current.label),
					senderContains: () => self.derive([state.value], ([current]) => current.senderContains),
					subjectContains: () => self.derive([state.value], ([current]) => current.subjectContains),
					maxWindowHours: () => self.derive([state.value], ([current]) => current.maxWindowHours),
					connectionId: () => self.derive([state.value], ([current]) => current.connectionId),
					intervalMinutes: () => self.derive([state.value], ([current]) => current.intervalMinutes),
					lastCheckedAt: () => self.derive([state.value], ([current]) => current.lastCheckedAt),
					matchedCount: () => self.derive([state.value], ([current]) => current.matchedCount),
					coverageGap: () => self.derive([state.value], ([current]) => current.coverageGap),
					status: () => self.derive([state.value], ([current]) => current.status),
					updateRule: (
						{ label, senderContains, subjectContains, maxWindowHours, connectionId, intervalMinutes },
						ctx,
					) =>
						state.update(
							(current) => ({
								...current,
								label: label.trim() || "Inbox",
								senderContains: senderContains.trim(),
								subjectContains: subjectContains.trim(),
								maxWindowHours: clampWindowHours(maxWindowHours),
								connectionId: connectionId !== undefined ? connectionId.trim() : current.connectionId,
								intervalMinutes:
									intervalMinutes !== undefined
										? normalizeIntervalMinutes(intervalMinutes)
										: current.intervalMinutes,
							}),
							ctx,
						),
					recordCheck: ({ checkedAt, matchedCount, coverageGap, status }, ctx) =>
						state.update(
							(current) => ({
								...current,
								lastCheckedAt: checkedAt,
								matchedCount,
								coverageGap: coverageGap.trim(),
								status: coverageGap.trim().length > 0 ? "coverage-gap" : status,
							}),
							ctx,
						),
					runCheck: (ctx) => executeWatchCheck(ctx, { persistLatest: false }),
					refreshSnapshot: (ctx) => executeWatchCheck(ctx, { persistLatest: true }),
				};
			},
			making: async ({ thing, input }, ctx) => {
				if (
					input.label !== undefined ||
					input.senderContains !== undefined ||
					input.subjectContains !== undefined ||
					input.maxWindowHours !== undefined ||
					input.connectionId !== undefined ||
					input.intervalMinutes !== undefined
				) {
					await WatchState.start(
						thing,
						{
							...DEFAULT_WATCH_STATE,
							label: input.label?.trim() || DEFAULT_WATCH_STATE.label,
							senderContains: input.senderContains?.trim() ?? DEFAULT_WATCH_STATE.senderContains,
							subjectContains: input.subjectContains?.trim() ?? DEFAULT_WATCH_STATE.subjectContains,
							maxWindowHours: clampWindowHours(input.maxWindowHours ?? DEFAULT_WATCH_STATE.maxWindowHours),
							connectionId: input.connectionId?.trim() ?? DEFAULT_WATCH_STATE.connectionId,
							intervalMinutes: normalizeIntervalMinutes(
								input.intervalMinutes ?? DEFAULT_WATCH_STATE.intervalMinutes,
							),
						},
						ctx,
					);
				}
			},
		});
	});
}

export default createGmailServerFacet();
