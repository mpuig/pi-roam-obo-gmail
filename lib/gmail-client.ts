// Strictly read-only, bounded Gmail checker backed by single-use / quota-limited JIT grants.
// Separates manual inbox snapshots (`persistLatest: true`) from recurring rule checks (`persistLatest: false`)
// and always surfaces an explicit coverageGap on failure or truncation (honest silence).

import { createJitGrantManager, JitGrantError, type JitGrantManager } from "./jit-grant.ts";
import {
	clampWindowHours,
	evaluateMailRule,
	isConnectionId,
	isMessageId,
	isRecord,
	MAX_MAIL_MESSAGES,
	type MailCheckSnapshot,
	type MailMessage,
	type MailRule,
	type MailSnapshotStore,
	mailHeader,
} from "./mail-store.ts";

export const GMAIL_API_HOST = "gmail.googleapis.com";
export const GMAIL_MESSAGES_PATH = "/gmail/v1/users/me/messages";
export const GMAIL_MESSAGES_URL = `https://${GMAIL_API_HOST}${GMAIL_MESSAGES_PATH}`;
export const GMAIL_REQUIRED_SCOPE = "gmail.readonly" as const;

const METADATA_HEADERS = ["From", "Subject", "Date"] as const;
const EXCLUDED_LABELS = ["SPAM", "TRASH", "DRAFT", "SENT"] as const;
const MAX_RESPONSE_BYTES = 64 * 1024;
const CHECK_TIMEOUT_MS = 30_000;

export type WatchStatus = "idle" | "attention" | "coverage-gap";

export type GmailFailureReason =
	| "token-unavailable"
	| "unauthorized"
	| "http-error"
	| "network-error"
	| "response-invalid"
	| "response-too-large"
	| "aborted"
	| "grant-refused";

export type GmailTokenProvider = (input: {
	readonly connectionId: string;
	readonly scope: typeof GMAIL_REQUIRED_SCOPE;
}) => string | undefined | Promise<string | undefined>;

export type CheckGmailOptions = {
	readonly connectionId: string;
	readonly assignmentId?: string;
	readonly windowHours?: number;
	readonly rule?: MailRule;
	readonly tokenProvider: GmailTokenProvider;
	readonly store?: MailSnapshotStore;
	readonly persistLatest?: boolean;
	readonly includeMessage?: (message: MailMessage) => boolean;
	readonly now?: () => number;
	readonly fetch?: typeof fetch;
	readonly signal?: AbortSignal;
	readonly grantManager?: JitGrantManager;
};

export type GmailCheckSuccess = {
	readonly ok: true;
	readonly checkedAt: number;
	readonly snapshot: MailCheckSnapshot;
	readonly matchedMessages: readonly MailMessage[];
	readonly matchedCount: number;
	readonly status: WatchStatus;
	readonly coverageGap: string;
};

export type GmailCheckFailure = {
	readonly ok: false;
	readonly checkedAt: number;
	readonly matchedMessages: readonly [];
	readonly matchedCount: 0;
	readonly status: "coverage-gap";
	readonly coverageGap: string;
	readonly reason: GmailFailureReason;
};

export type GmailCheckResult = GmailCheckSuccess | GmailCheckFailure;

class GmailCheckError extends Error {
	readonly reason: GmailFailureReason;
	readonly coverageGap: string;

	constructor(reason: GmailFailureReason, coverageGap: string) {
		super(coverageGap);
		this.name = "GmailCheckError";
		this.reason = reason;
		this.coverageGap = coverageGap;
	}
}

async function readBoundedJson(response: Response, signal: AbortSignal): Promise<Record<string, unknown>> {
	if (response.status === 401 || response.status === 403) {
		await response.body?.cancel();
		throw new GmailCheckError(
			"unauthorized",
			`Gmail authorization expired or rejected (HTTP ${response.status}). Re-authenticate before trusting silence.`,
		);
	}
	if (!response.ok) {
		await response.body?.cancel();
		throw new GmailCheckError("http-error", `Gmail API returned HTTP ${response.status}. No new snapshot confirmed.`);
	}
	if (!response.body) {
		throw new GmailCheckError("response-invalid", "Gmail API returned an empty body. No new snapshot confirmed.");
	}

	const reader = response.body.getReader();
	const decoder = new TextDecoder("utf8", { fatal: true });
	let bytes = 0;
	let text = "";
	try {
		for (;;) {
			const { done, value } = await reader.read();
			signal.throwIfAborted();
			if (done) break;
			bytes += value.byteLength;
			if (bytes > MAX_RESPONSE_BYTES) {
				throw new GmailCheckError(
					"response-too-large",
					"Gmail API response exceeded the 64 KiB safety bound. No new snapshot confirmed.",
				);
			}
			text += decoder.decode(value, { stream: true });
		}
		const parsed: unknown = JSON.parse(text + decoder.decode());
		if (!isRecord(parsed)) {
			throw new GmailCheckError(
				"response-invalid",
				"Gmail API returned an unexpected payload. No new snapshot confirmed.",
			);
		}
		return parsed;
	} catch (error) {
		if (error instanceof GmailCheckError) throw error;
		if (signal.aborted) {
			throw new GmailCheckError("aborted", "Gmail check timed out or was cancelled. No new snapshot confirmed.");
		}
		throw new GmailCheckError("response-invalid", "Gmail API returned malformed JSON. No new snapshot confirmed.");
	} finally {
		await reader.cancel();
	}
}

function parseMetadataMessage(value: Record<string, unknown>, expectedId: string): MailMessage | undefined {
	const { id, labelIds, payload } = value;
	if (
		id !== expectedId ||
		!Array.isArray(labelIds) ||
		labelIds.length > 128 ||
		!labelIds.every((label) => typeof label === "string" && label.length <= 128)
	) {
		throw new GmailCheckError(
			"response-invalid",
			"Gmail message metadata failed validation. No new snapshot confirmed.",
		);
	}
	if (!labelIds.includes("INBOX") || EXCLUDED_LABELS.some((label) => labelIds.includes(label))) {
		return undefined;
	}
	if (!isRecord(payload) || !Array.isArray(payload.headers) || payload.headers.length > 32) {
		throw new GmailCheckError(
			"response-invalid",
			"Gmail message headers failed validation. No new snapshot confirmed.",
		);
	}
	const values = new Map<string, string>();
	for (const header of payload.headers) {
		if (!isRecord(header) || typeof header.name !== "string" || typeof header.value !== "string") {
			throw new GmailCheckError(
				"response-invalid",
				"Gmail header entry failed validation. No new snapshot confirmed.",
			);
		}
		const name = header.name.toLowerCase();
		if (!values.has(name)) values.set(name, mailHeader(header.value));
	}
	return {
		id: expectedId,
		from: values.get("from") ?? "",
		subject: values.get("subject") ?? "",
		date: values.get("date") ?? "",
		unread: labelIds.includes("UNREAD"),
	};
}

function classifyError(error: unknown, checkedAt: number, signal: AbortSignal): GmailCheckFailure {
	if (error instanceof GmailCheckError) {
		return {
			ok: false,
			checkedAt,
			matchedMessages: [],
			matchedCount: 0,
			status: "coverage-gap",
			coverageGap: error.coverageGap,
			reason: error.reason,
		};
	}
	if (error instanceof JitGrantError) {
		const isTokenMissing = error.reason === "secret-unavailable";
		return {
			ok: false,
			checkedAt,
			matchedMessages: [],
			matchedCount: 0,
			status: "coverage-gap",
			coverageGap: isTokenMissing
				? "Gmail token unavailable. No new snapshot confirmed."
				: `Gmail JIT grant refused (${error.reason}). No new snapshot confirmed.`,
			reason: isTokenMissing ? "token-unavailable" : "grant-refused",
		};
	}
	if (signal.aborted) {
		return {
			ok: false,
			checkedAt,
			matchedMessages: [],
			matchedCount: 0,
			status: "coverage-gap",
			coverageGap: "Gmail check timed out or was cancelled. No new snapshot confirmed.",
			reason: "aborted",
		};
	}
	return {
		ok: false,
		checkedAt,
		matchedMessages: [],
		matchedCount: 0,
		status: "coverage-gap",
		coverageGap: "Gmail network request failed. No new snapshot confirmed.",
		reason: "network-error",
	};
}

/**
 * Executes a strictly read-only, bounded Gmail check using a single-use/quota-limited JIT grant.
 * Never throws secret material and always returns an explicit `coverageGap` on failure or truncation.
 */
export async function checkGmail({
	connectionId,
	assignmentId = "obo.gmail.check",
	windowHours: requestedWindowHours,
	rule,
	tokenProvider,
	store,
	persistLatest = true,
	includeMessage,
	now = Date.now,
	fetch: fetcher = fetch,
	signal,
	grantManager = createJitGrantManager({ now }),
}: CheckGmailOptions): Promise<GmailCheckResult> {
	const checkedAt = now();
	const timeoutSignal = AbortSignal.timeout(CHECK_TIMEOUT_MS);
	const bounded = signal ? AbortSignal.any([signal, timeoutSignal]) : timeoutSignal;

	if (!isConnectionId(connectionId)) {
		return {
			ok: false,
			checkedAt,
			matchedMessages: [],
			matchedCount: 0,
			status: "coverage-gap",
			coverageGap: "Invalid Gmail connection identifier. No new snapshot confirmed.",
			reason: "grant-refused",
		};
	}

	const windowHours = clampWindowHours(requestedWindowHours ?? rule?.maxWindowHours);
	const grant = grantManager.issue({
		connectionId,
		assignmentId,
		allowedHosts: [GMAIL_API_HOST],
		allowedPathPrefixes: [GMAIL_MESSAGES_PATH],
		maxRequests: MAX_MAIL_MESSAGES + 1,
		ttlMs: CHECK_TIMEOUT_MS,
		secretProvider: (id) => tokenProvider({ connectionId: id, scope: GMAIL_REQUIRED_SCOPE }),
	});

	const getJson = async (url: URL): Promise<Record<string, unknown>> => {
		const response = await grant.withAuthorizedSecret(url.hostname, url.pathname, async (bearer) => {
			try {
				return await fetcher(url, {
					method: "GET",
					redirect: "error",
					signal: bounded,
					headers: {
						Authorization: `Bearer ${bearer}`,
						Accept: "application/json",
					},
				});
			} catch {
				if (bounded.aborted) {
					throw new GmailCheckError(
						"aborted",
						"Gmail check timed out or was cancelled. No new snapshot confirmed.",
					);
				}
				throw new GmailCheckError("network-error", "Gmail network request failed. No new snapshot confirmed.");
			}
		});
		return readBoundedJson(response, bounded);
	};

	const readSnapshot = async (): Promise<MailCheckSnapshot> => {
		const listUrl = new URL(GMAIL_MESSAGES_URL);
		listUrl.search = new URLSearchParams({
			labelIds: "INBOX",
			includeSpamTrash: "false",
			maxResults: String(MAX_MAIL_MESSAGES),
			q: `after:${Math.floor(now() / 1000 - windowHours * 3600)}`,
		}).toString();

		const page = await getJson(listUrl);
		const truncated = Object.hasOwn(page, "nextPageToken");
		if (
			truncated &&
			(typeof page.nextPageToken !== "string" || !page.nextPageToken || page.nextPageToken.length > 4096)
		) {
			throw new GmailCheckError(
				"response-invalid",
				"Gmail pagination token failed validation. No new snapshot confirmed.",
			);
		}
		const entries =
			!Object.hasOwn(page, "messages") && page.resultSizeEstimate === 0 && !truncated ? [] : page.messages;
		if (
			!Array.isArray(entries) ||
			entries.length > MAX_MAIL_MESSAGES ||
			(!entries.length && (truncated || (page.resultSizeEstimate !== undefined && page.resultSizeEstimate !== 0)))
		) {
			throw new GmailCheckError(
				"response-invalid",
				"Gmail message list failed validation. No new snapshot confirmed.",
			);
		}

		const ids = new Set<string>();
		for (const entry of entries) {
			if (!isRecord(entry) || !isMessageId(entry.id) || ids.has(entry.id)) {
				throw new GmailCheckError(
					"response-invalid",
					"Gmail message identifier failed validation. No new snapshot confirmed.",
				);
			}
			ids.add(entry.id);
		}

		const messages: MailMessage[] = [];
		for (const messageId of ids) {
			const detailUrl = new URL(`${GMAIL_MESSAGES_URL}/${messageId}`);
			detailUrl.search = new URLSearchParams([
				["format", "metadata"],
				...METADATA_HEADERS.map((header): [string, string] => ["metadataHeaders", header]),
				["fields", "id,internalDate,labelIds,payload(headers)"],
			]).toString();
			const item = parseMetadataMessage(await getJson(detailUrl), messageId);
			if (item && (!includeMessage || includeMessage(item))) {
				messages.push(item);
			}
		}

		return {
			state: "checked",
			checkedAt: now(),
			connectionId,
			windowHours,
			messages,
			unreadCount: messages.filter((item) => item.unread).length,
			truncated,
			...(includeMessage ? { filtered: true as const } : {}),
		};
	};

	try {
		const snapshot = persistLatest && store ? await store.check(readSnapshot, bounded) : await readSnapshot();
		const matchedMessages = rule ? evaluateMailRule(rule, snapshot.messages) : snapshot.messages;
		const matchedCount = matchedMessages.length;
		const coverageGap = snapshot.truncated
			? `Gmail response truncated at ${MAX_MAIL_MESSAGES} messages within ${windowHours}h; coverage is incomplete.`
			: "";
		const status: WatchStatus = snapshot.truncated ? "coverage-gap" : matchedCount > 0 ? "attention" : "idle";
		return {
			ok: true,
			checkedAt: snapshot.checkedAt,
			snapshot,
			matchedMessages,
			matchedCount,
			status,
			coverageGap,
		};
	} catch (error) {
		return classifyError(error, checkedAt, bounded);
	} finally {
		grant.revoke();
	}
}

/**
 * Runs a recurring rule check with `persistLatest: false` enforced so it can NEVER overwrite
 * the operator's manual inbox snapshot in `store`.
 */
export function runGmailRuleCheck(
	options: Omit<CheckGmailOptions, "persistLatest" | "rule"> & { readonly rule: MailRule },
): Promise<GmailCheckResult> {
	return checkGmail({
		...options,
		windowHours: options.rule.maxWindowHours,
		persistLatest: false,
	});
}
