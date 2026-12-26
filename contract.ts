// The obo.gmail contract: bounded read-only Gmail watches (`obo.gmail.watch`) and native Inbox attention requests
// (`obo.gmail.attention`). Data only: every facet imports it.

import { admin, bool, int, method, obj, oneOf, opt, participant, str, viewer } from "@earendil-works/pi-roam/v1";
import { messages } from "./messages.ts";
import { gmailPlugin } from "./plugin.ts";

/** A Gmail watch's one view (`obo.gmail.watch`). */
export const GmailWatchView = gmailPlugin.view("watch");

/** Honest read-only status of a Gmail watch. */
export const WatchStatusSchema = oneOf("idle", "attention", "coverage-gap");

/** Statuses that warrant an Inbox attention request. */
export const AttentionStatusSchema = oneOf("attention", "coverage-gap");

/** Bounded rule configuration for a Gmail watch. */
export const GmailRuleInput = obj({
	label: str({ max: 64 }),
	senderContains: str({ max: 256 }),
	subjectContains: str({ max: 256 }),
	maxWindowHours: int({ min: 1, max: 25 }),
});

/** Bounded check outcome recorded on a Gmail watch. */
export const RecordCheckInput = obj({
	checkedAt: int({ min: 0 }),
	matchedCount: int({ min: 0, max: 25 }),
	coverageGap: str({ max: 400 }),
	status: WatchStatusSchema,
});

/**
 * A read-only Gmail watch (`obo.gmail.watch`): stores bounded rule criteria and honest check status.
 * Admins make, place, and manage watches; Viewers read their configuration and status.
 */
export const GmailWatchKind = gmailPlugin.thing("watch", {
	version: 1,
	make: { atLeast: admin },
	placeAtLeast: admin,
	state: {
		label: str(),
		senderContains: str(),
		subjectContains: str(),
		maxWindowHours: int(),
		lastCheckedAt: int(),
		matchedCount: int(),
		coverageGap: str(),
		status: WatchStatusSchema,
	},
	methods: {
		/** Updates the bounded watch rule configuration. */
		updateRule: method(GmailRuleInput),
		/** Records a bounded check result (matched count, explicit coverage gap, honest status). */
		recordCheck: method(RecordCheckInput),
		/** Runs an isolated read-only rule check (`persistLatest: false`) and records its honest outcome. */
		runCheck: method(),
	},
	ticks: {
		read: {
			label: messages.message("tickRead"),
			gives: [
				"label",
				"senderContains",
				"subjectContains",
				"maxWindowHours",
				"lastCheckedAt",
				"matchedCount",
				"coverageGap",
				"status",
			],
			atLeast: viewer,
		},
		edit: {
			label: messages.message("tickEdit"),
			for: "people",
			gives: ["read", "updateRule", "recordCheck", "runCheck"],
			atLeast: admin,
		},
	},
	input: obj({
		label: opt(str({ max: 64 })),
		senderContains: opt(str({ max: 256 })),
		subjectContains: opt(str({ max: 256 })),
		maxWindowHours: opt(int({ min: 1, max: 25 })),
	}),
});

/**
 * Native Pi Roam Inbox alert (`obo.gmail.attention`) raised when a Gmail rule matches or a coverage gap occurs.
 * Carries only bounded, secret-free metadata.
 */
export const GmailAttentionRequest = gmailPlugin.request("attention", {
	version: 1,
	input: obj({
		watchLabel: str({ max: 64 }),
		status: AttentionStatusSchema,
		matchedCount: int({ min: 0, max: 25 }),
		coverageGap: str({ max: 400 }),
		checkedAt: int({ min: 0 }),
	}),
	answer: obj({ acknowledged: bool() }),
	answeredBy: { atLeast: participant },
	title: messages.message("attentionTitle"),
	describe: ({ watchLabel, status, matchedCount, coverageGap }) =>
		status === "coverage-gap"
			? `Gmail coverage gap (${watchLabel}): ${coverageGap || "Check incomplete"}`
			: `Gmail attention (${watchLabel}): ${matchedCount} matching message(s)`,
	waiting: "Waiting for a person to acknowledge the Gmail alert",
});
