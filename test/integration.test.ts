// End-to-end server integration tests for obo.gmail + obo.vault VaultAuthority:
// - Real VaultAuthority JIT bearer resolution + mocked Gmail API -> attention status + native Inbox card
// - refreshSnapshot (`persistLatest: true`) writes OBO_MAIL_LATEST_PATH while runCheck (`persistLatest: false`) isolates it
// - Model-free periodic scheduler detects missed scheduled windows and raises coverage-gap Inbox alerts
// - Revoked Vault connection produces honest coverage-gap + native Inbox alert

import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as context, defineFacet, RequestInbox, until } from "@earendil-works/pi-roam/v1";
import { kindServer, within } from "@earendil-works/pi-roam/v1/testing";
import { GmailWatchKind } from "../contract.ts";
import { GMAIL_API_HOST, GMAIL_MESSAGES_PATH } from "../lib/gmail-client.ts";
import { VaultAuthority } from "../lib/vault-authority.ts";
import { gmailPlugin } from "../plugin.ts";
import { createGmailServerFacet } from "../server.ts";
import { readLatestGmailStatus } from "../worker.ts";

const ROOT = fileURLToPath(new URL("../", import.meta.url));

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "content-type": "application/json" },
	});
}

type ConsumeArgs = {
	readonly connectionId?: string;
	readonly assignmentId: string;
	readonly provider: "google" | "github";
	readonly requiredScope: string;
	readonly requiredRepo?: string;
	readonly host: string;
	readonly path: string;
	readonly ttlMs?: number;
};

function createMockVaultFacet(
	onConsume: (args: ConsumeArgs) => {
		readonly connectionId: string;
		readonly grantId: string;
		readonly bearerToken: string;
		readonly expiresAt: number;
	},
) {
	return defineFacet((host) => {
		host.serve(VaultAuthority, () => ({
			listConnections: async () => [
				{
					id: "google-main",
					provider: "google" as const,
					account: "ada@example.com",
					allowedScopes: ["gmail.readonly"],
					allowedRepos: [],
					allowDraftOnly: true,
					status: "active" as const,
				},
			],
			selectConnection: async () => ({ connectionId: "google-main" }),
			consumeJitBearer: async (args) => onConsume(args),
		}));
	});
}

describe("obo.gmail + obo.vault server integration", () => {
	let tempDir: string;
	let previousEnvPath: string | undefined;

	beforeEach(async () => {
		tempDir = await mkdtemp(join(tmpdir(), "obo-gmail-integration-"));
		previousEnvPath = process.env.OBO_MAIL_LATEST_PATH;
		process.env.OBO_MAIL_LATEST_PATH = join(tempDir, "latest.json");
	});

	afterEach(async () => {
		if (previousEnvPath === undefined) {
			delete process.env.OBO_MAIL_LATEST_PATH;
		} else {
			process.env.OBO_MAIL_LATEST_PATH = previousEnvPath;
		}
		await rm(tempDir, { recursive: true, force: true });
	});

	it("resolves a JIT bearer token from VaultAuthority, matches rules, updates watch state, and raises a deduplicated Inbox alert", async () => {
		const nowMs = 1_700_000_000_000;
		const consumeCalls: ConsumeArgs[] = [];
		const authHeaders: Array<string | null> = [];

		const mockFetch: typeof fetch = async (input, init) => {
			const url = input instanceof URL ? input : new URL(String(input));
			authHeaders.push(new Headers(init?.headers).get("Authorization"));
			if (url.pathname === GMAIL_MESSAGES_PATH) {
				return jsonResponse({ messages: [{ id: "m1" }, { id: "m2" }] });
			}
			if (url.pathname === `${GMAIL_MESSAGES_PATH}/m1`) {
				return jsonResponse({
					id: "m1",
					labelIds: ["INBOX", "UNREAD"],
					payload: {
						headers: [
							{ name: "From", value: "billing@vendor.test" },
							{ name: "Subject", value: "Invoice #42 overdue" },
							{ name: "Date", value: "Mon, 01 Jan 2026 10:00:00 +0000" },
						],
					},
				});
			}
			return jsonResponse({
				id: "m2",
				labelIds: ["INBOX"],
				payload: {
					headers: [
						{ name: "From", value: "news@other.test" },
						{ name: "Subject", value: "Weekly digest" },
						{ name: "Date", value: "Mon, 01 Jan 2026 10:05:00 +0000" },
					],
				},
			});
		};

		const vaultFacet = createMockVaultFacet((args) => {
			consumeCalls.push(args);
			return {
				connectionId: "google-main",
				grantId: "grant-1",
				bearerToken: "ya29.jit-test-token",
				expiresAt: nowMs + 30_000,
			};
		});

		const k = await kindServer(
			{
				name: gmailPlugin.name,
				root: ROOT,
				server: createGmailServerFacet({ fetch: mockFetch, now: () => nowMs }),
			},
			GmailWatchKind,
			context,
			[{ name: "obo.vault", facet: vaultFacet }],
		);

		try {
			const ada = await k.person("Ada");
			const watch = await k.thingIn(k.pi, "Billing Alerts", {
				label: "Billing Alerts",
				senderContains: "billing@vendor.test",
				subjectContains: "invoice",
				maxWindowHours: 12,
			});
			await k.role(k.pi, watch, { kind: "person", person: ada.person }, "admin");

			await k.holding(ada, k.pi, watch, async (ref, ctx) => {
				await ref.runCheck!(ctx);
				await until(ref.status!, (v) => v === "attention", within("attention status", ctx));
				await until(ref.matchedCount!, (v) => v === 1, within("matched count", ctx));
				await until(ref.coverageGap!, (v) => v === "", within("no coverage gap", ctx));
				await until(ref.lastCheckedAt!, (v) => v === nowMs, within("checkedAt", ctx));

				// Running again in the same deduplication slot must not duplicate the Inbox alert.
				await ref.runCheck!(ctx);
			});

			assert.equal(consumeCalls.length, 2);
			assert.equal(consumeCalls[0]?.provider, "google");
			assert.equal(consumeCalls[0]?.requiredScope, "gmail.readonly");
			assert.equal(consumeCalls[0]?.host, GMAIL_API_HOST);
			assert.equal(consumeCalls[0]?.path, GMAIL_MESSAGES_PATH);
			assert.equal(consumeCalls[0]?.connectionId, undefined);
			assert.ok(authHeaders.length >= 3);
			for (const header of authHeaders) {
				assert.equal(header, "Bearer ya29.jit-test-token");
			}

			// Verify native Pi Roam Inbox card was raised via Things and deduplicated.
			const alerts = await k.host.root(
				async (ctx) => {
					const inbox = await ctx.get(RequestInbox, {});
					const page = await inbox.actionablePage({ limit: 20 }, ctx);
					return page.rows.filter((row) => row.type === "obo.gmail.attention");
				},
				context,
				{ principal: ada },
			);
			assert.equal(alerts.length, 1);
			assert.match(alerts[0]!.why, /Billing Alerts/);
			assert.match(alerts[0]!.why, /1 matching message/);
		} finally {
			await k.close();
		}
	});

	it("writes bounded metadata to OBO_MAIL_LATEST_PATH on refreshSnapshot and never overwrites it on runCheck", async () => {
		const nowMs = 1_700_000_000_000;
		let phase: "snapshot" | "rule" = "snapshot";

		const mockFetch: typeof fetch = async (input) => {
			const url = input instanceof URL ? input : new URL(String(input));
			if (url.pathname === GMAIL_MESSAGES_PATH) {
				return jsonResponse({
					messages: phase === "snapshot" ? [{ id: "snap-1" }] : [{ id: "rule-1" }, { id: "rule-2" }],
				});
			}
			if (url.pathname === `${GMAIL_MESSAGES_PATH}/snap-1`) {
				return jsonResponse({
					id: "snap-1",
					labelIds: ["INBOX", "UNREAD"],
					payload: {
						headers: [
							{ name: "From", value: "operator@example.com" },
							{ name: "Subject", value: "Manual snapshot" },
							{ name: "Date", value: "Mon, 01 Jan 2026 09:00:00 +0000" },
						],
					},
				});
			}
			return jsonResponse({
				id: url.pathname.endsWith("/rule-1") ? "rule-1" : "rule-2",
				labelIds: ["INBOX"],
				payload: {
					headers: [
						{ name: "From", value: "alerts@vendor.test" },
						{ name: "Subject", value: "Rule ping" },
						{ name: "Date", value: "Mon, 01 Jan 2026 10:00:00 +0000" },
					],
				},
			});
		};

		const vaultFacet = createMockVaultFacet(() => ({
			connectionId: "google-main",
			grantId: "grant-snap",
			bearerToken: "ya29.snap-token",
			expiresAt: nowMs + 30_000,
		}));

		const k = await kindServer(
			{
				name: gmailPlugin.name,
				root: ROOT,
				server: createGmailServerFacet({ fetch: mockFetch, now: () => nowMs }),
			},
			GmailWatchKind,
			context,
			[{ name: "obo.vault", facet: vaultFacet }],
		);

		try {
			const ada = await k.person("Ada");
			const watch = await k.thingIn(k.pi, "Ops", {
				label: "Ops",
				senderContains: "vendor.test",
				maxWindowHours: 12,
			});
			await k.role(k.pi, watch, { kind: "person", person: ada.person }, "admin");

			const snapshotPath = process.env.OBO_MAIL_LATEST_PATH!;

			await k.holding(ada, k.pi, watch, async (ref, ctx) => {
				// 1. Admin triggers manual refreshSnapshot (`persistLatest: true`)
				await ref.refreshSnapshot!(ctx);
				await until(ref.lastCheckedAt!, (v) => v === nowMs, within("snapshot checkedAt", ctx));

				const persistedBefore = await readFile(snapshotPath, "utf8");
				const statusBefore = await readLatestGmailStatus(snapshotPath);
				assert.equal(statusBefore.state, "checked");
				assert.equal(statusBefore.messageCount, 1);
				assert.equal(statusBefore.unreadCount, 1);

				// 2. Subsequent rule check (`persistLatest: false`) fetches different messages but MUST NOT touch latest.json
				phase = "rule";
				await ref.runCheck!(ctx);
				await until(ref.status!, (v) => v === "attention", within("rule attention", ctx));
				await until(ref.matchedCount!, (v) => v === 2, within("rule matches", ctx));

				const persistedAfter = await readFile(snapshotPath, "utf8");
				assert.equal(persistedAfter, persistedBefore);
			});
		} finally {
			await k.close();
		}
	});

	it("detects missed scheduled windows on the model-free scheduler and raises a coverage-gap Inbox alert", async () => {
		let nowMs = 1_700_000_000_000;

		const mockFetch: typeof fetch = async (input) => {
			const url = input instanceof URL ? input : new URL(String(input));
			if (url.pathname === GMAIL_MESSAGES_PATH) {
				return jsonResponse({ messages: [], resultSizeEstimate: 0 });
			}
			return new Response("not found", { status: 404 });
		};

		const vaultFacet = createMockVaultFacet(() => ({
			connectionId: "google-main",
			grantId: "grant-sched",
			bearerToken: "ya29.sched-token",
			expiresAt: nowMs + 30_000,
		}));

		const k = await kindServer(
			{
				name: gmailPlugin.name,
				root: ROOT,
				server: createGmailServerFacet({
					fetch: mockFetch,
					now: () => nowMs,
					scheduleTickMs: 25,
				}),
			},
			GmailWatchKind,
			context,
			[{ name: "obo.vault", facet: vaultFacet }],
		);

		try {
			const ada = await k.person("Ada");
			const watch = await k.thingIn(k.pi, "Scheduled Watch", {
				label: "Scheduled Watch",
				intervalMinutes: 15,
				maxWindowHours: 6,
			});
			await k.role(k.pi, watch, { kind: "person", person: ada.person }, "admin");

			// Record a previous check at t0, then simulate server downtime of 35 minutes (> 2 * 15m).
			await k.holding(ada, k.pi, watch, async (ref, ctx) => {
				await ref.recordCheck!(
					{
						checkedAt: nowMs,
						matchedCount: 0,
						coverageGap: "",
						status: "idle",
					},
					ctx,
				);
				await until(ref.lastCheckedAt!, (v) => v === nowMs, within("recorded baseline", ctx));
			});

			nowMs += 35 * 60_000;

			// When the watch becomes live again, the model-free scheduler immediately runs and surfaces the missed slot!
			await k.holding(ada, k.pi, watch, async (ref, ctx) => {
				await until(ref.status!, (v) => v === "coverage-gap", within("missed slot coverage gap", ctx));
				await until(
					ref.coverageGap!,
					(v) => /Missed scheduled check window/i.test(v),
					within("missed slot notice", ctx),
				);
				await until(ref.lastCheckedAt!, (v) => v === nowMs, within("updated checkedAt", ctx));
			});

			const alerts = await k.host.root(
				async (ctx) => {
					const inbox = await ctx.get(RequestInbox, {});
					const page = await inbox.actionablePage({ limit: 20 }, ctx);
					return page.rows.filter((row) => row.type === "obo.gmail.attention");
				},
				context,
				{ principal: ada },
			);
			assert.equal(alerts.length, 1);
			assert.match(alerts[0]!.why, /Scheduled Watch/);
			assert.match(alerts[0]!.why, /Missed scheduled check window/i);
		} finally {
			await k.close();
		}
	});

	it("records a coverage-gap and raises an Inbox alert when VaultAuthority refuses a revoked connection", async () => {
		const nowMs = 1_700_000_000_000;
		const vaultFacet = createMockVaultFacet(() => {
			throw new Error("connection revoked");
		});

		const k = await kindServer(
			{
				name: gmailPlugin.name,
				root: ROOT,
				server: createGmailServerFacet({ now: () => nowMs }),
			},
			GmailWatchKind,
			context,
			[{ name: "obo.vault", facet: vaultFacet }],
		);

		try {
			const ada = await k.person("Ada");
			const watch = await k.thingIn(k.pi, "Revoked Watch", {
				label: "Revoked Watch",
				connectionId: "google-revoked",
			});
			await k.role(k.pi, watch, { kind: "person", person: ada.person }, "admin");

			await k.holding(ada, k.pi, watch, async (ref, ctx) => {
				await ref.runCheck!(ctx);
				await until(ref.status!, (v) => v === "coverage-gap", within("revoked coverage gap", ctx));
				await until(
					ref.coverageGap!,
					(v) => v.includes("Gmail token unavailable"),
					within("revoked gap text", ctx),
				);
			});

			const alerts = await k.host.root(
				async (ctx) => {
					const inbox = await ctx.get(RequestInbox, {});
					const page = await inbox.actionablePage({ limit: 20 }, ctx);
					return page.rows.filter((row) => row.type === "obo.gmail.attention");
				},
				context,
				{ principal: ada },
			);
			assert.equal(alerts.length, 1);
			assert.match(alerts[0]!.why, /Revoked Watch/);
			assert.match(alerts[0]!.why, /Gmail token unavailable/);
		} finally {
			await k.close();
		}
	});
});
