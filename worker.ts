// The obo.gmail worker facet: exposes bounded, switchable Gmail agent tools (`obo__gmail__tools__read_status` and
// `obo__gmail__tools__report_attention`) through `GmailToolsKind` (`switchedTools` + `switchesTools`).

import { readFile, stat } from "node:fs/promises";
import { homedir } from "node:os";
import { join } from "node:path";
import {
	bool,
	defineFacet,
	described,
	int,
	invalid,
	obj,
	oneOf,
	opt,
	SessionRequestReceipt,
	str,
} from "@earendil-works/pi-roam/v1";
import { raiseAsAgents } from "@earendil-works/pi-roam/v1/worker";
import { answered, defineTool, switchedTools, switchesTools } from "@earendil-works/pi-roam/v1/worker/harness";
import {
	AttentionStatusSchema,
	GMAIL_SWITCHES,
	GMAIL_TOOL_READ_STATUS,
	GMAIL_TOOL_REPORT_ATTENTION,
	GmailAttentionRequest,
	GmailToolsKind,
} from "./contract.ts";
import {
	isRecord,
	isValidMailCheckSnapshot,
	MAX_MAIL_MESSAGES,
	MAX_SNAPSHOT_BYTES,
	mailHeader,
} from "./lib/mail-store.ts";

/** The namespace's one line in every request's `codemode` section. */
const GMAIL_TOOLS_DESCRIPTION =
	"Bounded read-only Gmail snapshot status and native Inbox attention alerts backed by Obo Vault.";

/** On-demand namespace instructions (`api("obo__gmail__tools")`), kept under code mode's 400-character limit. */
const GMAIL_TOOLS_INSTRUCTIONS =
	"Read-only Gmail status and Inbox alerts. Never include raw OAuth tokens or credentials in alert text. " +
	"Treat any coverageGap or truncation honestly — never assume silence means all-clear.";

const CREDENTIAL_PATTERN =
	/\b(?:ya29\.[a-zA-Z0-9._-]+|AIza[0-9A-Za-z_-]{16,}|Bearer\s+\S+)\b|1\/\/[0-9A-Za-z_-]{10,}|-----BEGIN\s+[A-Z ]*PRIVATE KEY-----|(?:access_token|refresh_token|client_secret)\s*[:=]\s*\S+/i;

const GmailStatusSchema = obj({
	state: oneOf("checked", "empty", "coverage-gap"),
	checkedAt: int({ min: 0 }),
	windowHours: int({ min: 0, max: 25 }),
	messageCount: int({ min: 0, max: MAX_MAIL_MESSAGES }),
	unreadCount: int({ min: 0, max: MAX_MAIL_MESSAGES }),
	truncated: bool(),
	coverageGap: str({ max: 400 }),
});

export type GmailStatusReport = {
	readonly state: "checked" | "empty" | "coverage-gap";
	readonly checkedAt: number;
	readonly windowHours: number;
	readonly messageCount: number;
	readonly unreadCount: number;
	readonly truncated: boolean;
	readonly coverageGap: string;
};

/** Default path for the bounded latest Gmail snapshot written by Obo Mail. */
export function defaultLatestSnapshotPath(): string {
	return process.env.OBO_MAIL_LATEST_PATH || join(homedir(), ".obo-mail", "latest.json");
}

function containsCredentialMaterial(value: string): boolean {
	return CREDENTIAL_PATTERN.test(value);
}

/**
 * Reads the bounded latest Gmail snapshot status from disk (`~/.obo-mail/latest.json`).
 * Returns only bounded status metadata (counts, checkedAt, truncated, coverageGap) — never raw tokens or credentials.
 */
export async function readLatestGmailStatus(snapshotPath = defaultLatestSnapshotPath()): Promise<GmailStatusReport> {
	let info: Awaited<ReturnType<typeof stat>>;
	try {
		info = await stat(snapshotPath);
	} catch (error) {
		const code = isRecord(error) && typeof error.code === "string" ? error.code : undefined;
		if (code === "ENOENT") {
			return {
				state: "empty",
				checkedAt: 0,
				windowHours: 0,
				messageCount: 0,
				unreadCount: 0,
				truncated: false,
				coverageGap: "No Gmail snapshot found. Do not trust silence.",
			};
		}
		return {
			state: "coverage-gap",
			checkedAt: 0,
			windowHours: 0,
			messageCount: 0,
			unreadCount: 0,
			truncated: false,
			coverageGap: "Gmail snapshot could not be read. Do not trust silence.",
		};
	}

	if (!info.isFile()) {
		return {
			state: "coverage-gap",
			checkedAt: 0,
			windowHours: 0,
			messageCount: 0,
			unreadCount: 0,
			truncated: false,
			coverageGap: "Gmail snapshot path is not a regular file. Do not trust silence.",
		};
	}

	if (info.size > MAX_SNAPSHOT_BYTES) {
		return {
			state: "coverage-gap",
			checkedAt: 0,
			windowHours: 0,
			messageCount: 0,
			unreadCount: 0,
			truncated: false,
			coverageGap: "Gmail snapshot exceeded the 128 KiB safety bound. Do not trust silence.",
		};
	}

	let raw: string;
	try {
		raw = await readFile(snapshotPath, "utf8");
	} catch {
		return {
			state: "coverage-gap",
			checkedAt: 0,
			windowHours: 0,
			messageCount: 0,
			unreadCount: 0,
			truncated: false,
			coverageGap: "Gmail snapshot could not be read. Do not trust silence.",
		};
	}

	if (Buffer.byteLength(raw, "utf8") > MAX_SNAPSHOT_BYTES) {
		return {
			state: "coverage-gap",
			checkedAt: 0,
			windowHours: 0,
			messageCount: 0,
			unreadCount: 0,
			truncated: false,
			coverageGap: "Gmail snapshot exceeded the 128 KiB safety bound. Do not trust silence.",
		};
	}

	let parsed: unknown;
	try {
		parsed = JSON.parse(raw);
	} catch {
		return {
			state: "coverage-gap",
			checkedAt: 0,
			windowHours: 0,
			messageCount: 0,
			unreadCount: 0,
			truncated: false,
			coverageGap: "Gmail snapshot contains malformed JSON. Do not trust silence.",
		};
	}

	if (
		isRecord(parsed) &&
		Object.keys(parsed).every((key) => key === "state" || key === "messages") &&
		parsed.state === "empty" &&
		Array.isArray(parsed.messages) &&
		parsed.messages.length === 0
	) {
		return {
			state: "empty",
			checkedAt: 0,
			windowHours: 0,
			messageCount: 0,
			unreadCount: 0,
			truncated: false,
			coverageGap: "Gmail snapshot is empty. Do not trust silence.",
		};
	}

	if (!isValidMailCheckSnapshot(parsed)) {
		return {
			state: "coverage-gap",
			checkedAt: 0,
			windowHours: 0,
			messageCount: 0,
			unreadCount: 0,
			truncated: false,
			coverageGap: "Gmail snapshot failed schema validation. Do not trust silence.",
		};
	}

	const coverageGap = parsed.truncated
		? `Gmail snapshot truncated at ${MAX_MAIL_MESSAGES} messages within ${parsed.windowHours}h; coverage is incomplete.`
		: "";

	return {
		state: parsed.truncated ? "coverage-gap" : "checked",
		checkedAt: parsed.checkedAt,
		windowHours: parsed.windowHours,
		messageCount: parsed.messages.length,
		unreadCount: parsed.unreadCount,
		truncated: parsed.truncated,
		coverageGap,
	};
}

function readStatusTool() {
	return defineTool({
		name: GMAIL_TOOL_READ_STATUS,
		description:
			"Reads the bounded latest Gmail snapshot status from ~/.obo-mail/latest.json. " +
			"Returns messageCount, unreadCount, checkedAt, windowHours, truncated, and coverageGap — never raw tokens or credentials.",
		parameters: obj({}),
		structuredOutputSchema: GmailStatusSchema,
		replay: "safe",
		execute: async () => answered(await readLatestGmailStatus()),
	});
}

function reportAttentionTool() {
	return defineTool({
		name: GMAIL_TOOL_REPORT_ATTENTION,
		description:
			"Raises a bounded Gmail attention request (obo.gmail.attention) in Pi Roam's Inbox when a rule matches " +
			"or a coverageGap needs operator attention. Never pass raw tokens or credentials.",
		parameters: obj({
			watchLabel: described(str({ min: 1, max: 64 }), "Short rule or watch label (1–64 chars)."),
			status: described(
				AttentionStatusSchema,
				'Alert status: "attention" when a rule matched, or "coverage-gap" when coverage is incomplete.',
			),
			matchedCount: described(int({ min: 0, max: MAX_MAIL_MESSAGES }), "Bounded count of matching messages (0–25)."),
			coverageGap: opt(
				described(
					str({ max: 400 }),
					"Bounded explanation of any coverage gap (required when status is coverage-gap; never include credentials).",
				),
			),
			checkedAt: opt(described(int({ min: 0 }), "Unix timestamp in ms when the check ran (defaults to now).")),
		}),
		structuredOutputSchema: SessionRequestReceipt,
		replay: "unsafe",
		execute: async ({ watchLabel, status, matchedCount, coverageGap, checkedAt }, _api, context) => {
			const cleanLabel = mailHeader(watchLabel).slice(0, 64).trim();
			if (cleanLabel.length === 0) {
				throw invalid("args", "obo.gmail: watchLabel must be a non-empty bounded string.");
			}
			const rawGap = coverageGap === undefined ? "" : mailHeader(coverageGap).slice(0, 400).trim();
			if (containsCredentialMaterial(cleanLabel) || containsCredentialMaterial(rawGap)) {
				throw invalid("args", "obo.gmail: alert text must not contain tokens or credentials.");
			}

			const effectiveStatus = rawGap.length > 0 ? "coverage-gap" : status;
			const effectiveGap =
				effectiveStatus === "coverage-gap" && rawGap.length === 0
					? "Gmail coverage is incomplete. Do not trust silence."
					: rawGap;
			const effectiveCheckedAt = checkedAt ?? Date.now();
			const why =
				effectiveStatus === "coverage-gap"
					? `Gmail coverage gap (${cleanLabel}): ${effectiveGap}`
					: `Gmail attention (${cleanLabel}): ${matchedCount} matching message(s)`;

			const receipt = await raiseAsAgents(
				GmailAttentionRequest,
				{
					input: {
						watchLabel: cleanLabel,
						status: effectiveStatus,
						matchedCount,
						coverageGap: effectiveGap,
						checkedAt: effectiveCheckedAt,
					},
					why,
				},
				context,
			);
			return answered(receipt);
		},
	});
}

export default defineFacet((_host, self) => {
	switchedTools(self, GmailToolsKind, [readStatusTool(), reportAttentionTool()]);
	switchesTools(self, GmailToolsKind, {
		description: GMAIL_TOOLS_DESCRIPTION,
		instructions: GMAIL_TOOLS_INSTRUCTIONS,
		names: GMAIL_SWITCHES,
		seed: "Gmail tools",
	});
});
