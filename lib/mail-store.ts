// Bounded read-only mail snapshot validation, rule evaluation, and isolated snapshot storage.
// Ported from Obo's personal-mail store so manual inbox snapshots are never overwritten by recurring rule checks.

import { randomUUID } from "node:crypto";
import { mkdir, rename, rm, writeFile } from "node:fs/promises";
import { homedir } from "node:os";
import { dirname, join } from "node:path";

export const MAX_MAIL_MESSAGES = 25;
export const MIN_WINDOW_HOURS = 1;
export const DEFAULT_WINDOW_HOURS = 24;
export const MAX_WINDOW_HOURS = 25;
export const MAX_SNAPSHOT_BYTES = 128 * 1024;

/** Default path for the bounded latest Gmail snapshot written by Obo Mail / obo.gmail. */
export function defaultLatestSnapshotPath(): string {
	return process.env.OBO_MAIL_LATEST_PATH || join(homedir(), ".obo-mail", "latest.json");
}

const UNSAFE_HEADER_CHARS = /[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]/gu;
const MESSAGE_ID_PATTERN = /^[a-zA-Z0-9_-]{1,128}$/u;
const CONNECTION_ID_PATTERN = /^[a-zA-Z0-9._-]{1,128}$/u;

export type MailMessage = {
	readonly id: string;
	readonly from: string;
	readonly subject: string;
	readonly date: string;
	readonly unread: boolean;
};

export type MailCheckSnapshot = {
	readonly state: "checked";
	readonly checkedAt: number;
	readonly connectionId: string;
	readonly windowHours: number;
	readonly messages: readonly MailMessage[];
	readonly unreadCount: number;
	readonly truncated: boolean;
	readonly filtered?: true;
};

export type MailSnapshot = MailCheckSnapshot | { readonly state: "empty"; readonly messages: readonly [] };

export type MailRule = {
	readonly label: string;
	readonly senderContains: string;
	readonly subjectContains: string;
	readonly maxWindowHours: number;
};

export type MailSnapshotStore = {
	read(): MailSnapshot;
	check(operation: () => Promise<MailCheckSnapshot>, signal?: AbortSignal): Promise<MailCheckSnapshot>;
};

export const mailUnavailable = () => new Error("Gmail check unavailable. No new snapshot confirmed.");

export function isRecord(value: unknown): value is Record<string, unknown> {
	return typeof value === "object" && value !== null && !Array.isArray(value);
}

function hasOnlyKeys(value: Record<string, unknown>, allowed: readonly string[]): boolean {
	const allowedSet = new Set(allowed);
	return Object.keys(value).every((key) => allowedSet.has(key));
}

export function isMessageId(id: unknown): id is string {
	return typeof id === "string" && MESSAGE_ID_PATTERN.test(id);
}

export function isConnectionId(id: unknown): id is string {
	return typeof id === "string" && CONNECTION_ID_PATTERN.test(id);
}

/** Strips control/format characters, collapses whitespace, and caps a header at 256 Unicode code points. */
export function mailHeader(value: string): string {
	const text = value.replace(UNSAFE_HEADER_CHARS, " ").replace(/\s+/gu, " ").trim();
	return Array.from(text).slice(0, 256).join("").trimEnd();
}

/** Clamps a requested lookback window to the strict 1..25 hour bound. */
export function clampWindowHours(hours: number | undefined): number {
	if (typeof hours !== "number" || !Number.isFinite(hours)) return DEFAULT_WINDOW_HOURS;
	return Math.max(MIN_WINDOW_HOURS, Math.min(MAX_WINDOW_HOURS, Math.floor(hours)));
}

export function isValidMailMessage(value: unknown): value is MailMessage {
	return (
		isRecord(value) &&
		hasOnlyKeys(value, ["id", "from", "subject", "date", "unread"]) &&
		isMessageId(value.id) &&
		typeof value.unread === "boolean" &&
		[value.from, value.subject, value.date].every(
			(field) => typeof field === "string" && field.length <= 512 && mailHeader(field) === field,
		)
	);
}

export function isValidMailCheckSnapshot(value: unknown): value is MailCheckSnapshot {
	if (
		!isRecord(value) ||
		!hasOnlyKeys(value, [
			"state",
			"checkedAt",
			"connectionId",
			"windowHours",
			"messages",
			"unreadCount",
			"truncated",
			"filtered",
		])
	) {
		return false;
	}
	const { state, checkedAt, connectionId, windowHours, messages, unreadCount, truncated, filtered } = value;
	return (
		state === "checked" &&
		typeof checkedAt === "number" &&
		Number.isSafeInteger(checkedAt) &&
		checkedAt >= 0 &&
		checkedAt <= 8.64e15 &&
		isConnectionId(connectionId) &&
		typeof windowHours === "number" &&
		Number.isInteger(windowHours) &&
		windowHours >= MIN_WINDOW_HOURS &&
		windowHours <= MAX_WINDOW_HOURS &&
		typeof truncated === "boolean" &&
		(filtered === undefined || filtered === true) &&
		Array.isArray(messages) &&
		messages.length <= MAX_MAIL_MESSAGES &&
		messages.every(isValidMailMessage) &&
		new Set(messages.map((item) => item.id)).size === messages.length &&
		unreadCount === messages.filter((item) => item.unread).length
	);
}

/** Evaluates whether a sanitized message matches a bounded watch rule. */
export function matchesMailRule(rule: MailRule, message: MailMessage): boolean {
	const senderNeedle = rule.senderContains.trim().toLowerCase();
	const subjectNeedle = rule.subjectContains.trim().toLowerCase();
	if (senderNeedle.length > 0 && !message.from.toLowerCase().includes(senderNeedle)) return false;
	if (subjectNeedle.length > 0 && !message.subject.toLowerCase().includes(subjectNeedle)) return false;
	return true;
}

/** Filters messages against a bounded watch rule. */
export function evaluateMailRule(rule: MailRule, messages: readonly MailMessage[]): readonly MailMessage[] {
	return messages.filter((message) => matchesMailRule(rule, message));
}

function emptySnapshot(): MailSnapshot {
	return { state: "empty", messages: [] };
}

function cloneSnapshot(snapshot: MailCheckSnapshot): MailCheckSnapshot {
	return {
		...snapshot,
		messages: snapshot.messages.map((message) => ({ ...message })),
	};
}

/**
 * Snapshot store for operator inbox snapshots (`persistLatest: true`).
 * Serializes updates and validates snapshot integrity before replacing the latest confirmed snapshot.
 * When `snapshotPath` is provided, atomically persists the validated bounded JSON snapshot to disk.
 */
export function createMailSnapshotStore(snapshotPath?: string | (() => string)): MailSnapshotStore {
	let latest: MailSnapshot = emptySnapshot();
	let pending: Promise<void> = Promise.resolve();

	return {
		read(): MailSnapshot {
			return latest.state === "empty" ? emptySnapshot() : cloneSnapshot(latest);
		},
		async check(operation: () => Promise<MailCheckSnapshot>, signal?: AbortSignal): Promise<MailCheckSnapshot> {
			const previous = pending;
			let release!: () => void;
			pending = new Promise<void>((resolve) => {
				release = resolve;
			});
			await previous;
			try {
				signal?.throwIfAborted();
				const snapshot = await operation();
				const serialized = JSON.stringify(snapshot);
				if (!isValidMailCheckSnapshot(snapshot) || Buffer.byteLength(serialized) > MAX_SNAPSHOT_BYTES) {
					throw mailUnavailable();
				}
				const target = typeof snapshotPath === "function" ? snapshotPath() : snapshotPath;
				if (target) {
					await mkdir(dirname(target), { recursive: true });
					const tmpPath = `${target}.${randomUUID()}.tmp`;
					try {
						await writeFile(tmpPath, serialized, { encoding: "utf8", mode: 0o600 });
						await rename(tmpPath, target);
					} catch (error) {
						await rm(tmpPath, { force: true }).catch(() => {});
						throw error;
					}
				}
				const cloned = cloneSnapshot(snapshot);
				latest = cloned;
				return cloneSnapshot(cloned);
			} finally {
				release();
			}
		},
	};
}
