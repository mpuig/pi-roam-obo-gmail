// The obo.gmail server facet: serves GmailAttentionRequest and GmailWatchKind with atomic per-watch state.
// Rule checks run with `persistLatest: false` and never fabricate an all-clear when Obo Vault credentials are absent.

import { defineFacet, int, obj, str } from "@earendil-works/pi-roam/v1";
import { switchesValue } from "@earendil-works/pi-roam/v1/harness";
import { serveRequestTypes, thingServer } from "@earendil-works/pi-roam/v1/server";
import { serveToolSwitches } from "@earendil-works/pi-roam/v1/server/harness";
import {
	GMAIL_SWITCHES,
	GmailAttentionRequest,
	GmailToolsKind,
	GmailWatchKind,
	WatchStatusSchema,
} from "./contract.ts";
import { runGmailRuleCheck } from "./lib/gmail-client.ts";
import { clampWindowHours, DEFAULT_WINDOW_HOURS } from "./lib/mail-store.ts";
import { gmailPlugin } from "./plugin.ts";

const WatchStateSchema = obj({
	label: str(),
	senderContains: str(),
	subjectContains: str(),
	maxWindowHours: int(),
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
	lastCheckedAt: 0,
	matchedCount: 0,
	coverageGap: "",
	status: "idle",
};

/** Stored rule configuration and honest read-only check status for one Gmail watch. */
const WatchState = gmailPlugin.thingValue(GmailWatchKind, "state", {
	version: 1,
	schema: WatchStateSchema,
	empty: DEFAULT_WATCH_STATE,
});

/** The Gmail agent tools' switches, a value per thing (`switchesValue`). */
const GmailSwitches = gmailPlugin.thingValue(GmailToolsKind, "switches", switchesValue(GMAIL_SWITCHES));

export default defineFacet((host, self) => {
	serveRequestTypes(self, [GmailAttentionRequest]);
	serveToolSwitches(host, GmailToolsKind, GMAIL_SWITCHES, GmailSwitches);
	thingServer(host, GmailWatchKind, {
		values: [WatchState],
		implement: ({ thing, self }) => {
			const state = WatchState.at(self, thing);
			return {
				label: () => self.derive([state.value], ([current]) => current.label),
				senderContains: () => self.derive([state.value], ([current]) => current.senderContains),
				subjectContains: () => self.derive([state.value], ([current]) => current.subjectContains),
				maxWindowHours: () => self.derive([state.value], ([current]) => current.maxWindowHours),
				lastCheckedAt: () => self.derive([state.value], ([current]) => current.lastCheckedAt),
				matchedCount: () => self.derive([state.value], ([current]) => current.matchedCount),
				coverageGap: () => self.derive([state.value], ([current]) => current.coverageGap),
				status: () => self.derive([state.value], ([current]) => current.status),
				updateRule: ({ label, senderContains, subjectContains, maxWindowHours }, ctx) =>
					state.update(
						(current) => ({
							...current,
							label: label.trim() || "Inbox",
							senderContains: senderContains.trim(),
							subjectContains: subjectContains.trim(),
							maxWindowHours: clampWindowHours(maxWindowHours),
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
				runCheck: async (ctx) => {
					const current = state.value.value;
					const result = await runGmailRuleCheck({
						connectionId: `watch-${thing}`,
						rule: {
							label: current.label,
							senderContains: current.senderContains,
							subjectContains: current.subjectContains,
							maxWindowHours: current.maxWindowHours,
						},
						// No Obo Vault bearer token is bound in standalone server execution: returns an honest coverage-gap.
						tokenProvider: () => undefined,
					});
					return state.update(
						(latest) => ({
							...latest,
							lastCheckedAt: result.checkedAt,
							matchedCount: result.matchedCount,
							coverageGap: result.coverageGap,
							status: result.status,
						}),
						ctx,
					);
				},
			};
		},
		making: async ({ thing, input }, ctx) => {
			if (
				input.label !== undefined ||
				input.senderContains !== undefined ||
				input.subjectContains !== undefined ||
				input.maxWindowHours !== undefined
			) {
				await WatchState.start(
					thing,
					{
						...DEFAULT_WATCH_STATE,
						label: input.label?.trim() || DEFAULT_WATCH_STATE.label,
						senderContains: input.senderContains?.trim() ?? DEFAULT_WATCH_STATE.senderContains,
						subjectContains: input.subjectContains?.trim() ?? DEFAULT_WATCH_STATE.subjectContains,
						maxWindowHours: clampWindowHours(input.maxWindowHours ?? DEFAULT_WATCH_STATE.maxWindowHours),
					},
					ctx,
				);
			}
		},
	});
});
