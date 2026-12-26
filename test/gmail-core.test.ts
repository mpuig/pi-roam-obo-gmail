// Deterministic unit tests for Obo's ported read-only Gmail core:
// - JIT grant host/path/quota/TTL enforcement & secret custody
// - Bounded read-only Gmail fetch with mocked transport
// - `persistLatest: false` rule isolation (never overwriting manual inbox snapshots)
// - Honest `coverageGap` on HTTP 401, network failure, response truncation, oversized body, and missing token

import assert from "node:assert/strict";
import { describe, it } from "node:test";
import { checkGmail, GMAIL_API_HOST, GMAIL_MESSAGES_PATH, runGmailRuleCheck } from "../lib/gmail-client.ts";
import { createJitGrantManager, JitGrantError } from "../lib/jit-grant.ts";
import { createMailSnapshotStore, mailHeader } from "../lib/mail-store.ts";

function jsonResponse(body: unknown, status = 200): Response {
	return new Response(JSON.stringify(body), {
		status,
		headers: { "content-type": "application/json" },
	});
}

describe("JIT grant custody", () => {
	it("enforces host allowlist, canonical path prefix, request quota, TTL, and secret non-leakage", async () => {
		let nowMs = 1_700_000_000_000;
		const manager = createJitGrantManager({ now: () => nowMs });
		const grant = manager.issue({
			connectionId: "conn-1",
			assignmentId: "gmail-check",
			allowedHosts: [GMAIL_API_HOST],
			allowedPathPrefixes: [GMAIL_MESSAGES_PATH],
			maxRequests: 2,
			ttlMs: 10_000,
			secretProvider: () => "super-secret-token",
		});

		// Disallowed host rejected
		await assert.rejects(
			() => grant.withAuthorizedSecret("evil.example.com", GMAIL_MESSAGES_PATH, async () => "nope"),
			(err: unknown) => err instanceof JitGrantError && err.reason === "host-not-allowed",
		);

		// Disallowed path rejected
		await assert.rejects(
			() => grant.withAuthorizedSecret(GMAIL_API_HOST, "/gmail/v1/users/me/drafts", async () => "nope"),
			(err: unknown) => err instanceof JitGrantError && err.reason === "path-not-allowed",
		);

		// Path traversal rejected
		await assert.rejects(
			() => grant.withAuthorizedSecret(GMAIL_API_HOST, "/gmail/v1/users/me/messages/../send", async () => "nope"),
			(err: unknown) => err instanceof JitGrantError && err.reason === "invalid-request",
		);

		// Returning the secret directly is refused
		await assert.rejects(
			() => grant.withAuthorizedSecret(GMAIL_API_HOST, GMAIL_MESSAGES_PATH, async (secret) => secret),
			(err: unknown) => err instanceof JitGrantError && err.reason === "invalid-request",
		);
		assert.equal(grant.remainingRequests, 1);

		// Second valid request succeeds and exhausts quota
		const ok = await grant.withAuthorizedSecret(
			GMAIL_API_HOST,
			`${GMAIL_MESSAGES_PATH}/msg-1`,
			async (secret) => secret.length > 0,
		);
		assert.equal(ok, true);
		assert.equal(grant.remainingRequests, 0);

		// Quota exhausted refuses further use
		await assert.rejects(
			() => grant.withAuthorizedSecret(GMAIL_API_HOST, GMAIL_MESSAGES_PATH, async () => "third"),
			(err: unknown) => err instanceof JitGrantError && err.reason === "quota-exhausted",
		);

		// TTL expiry refuses use
		const expiring = manager.issue({
			connectionId: "conn-1",
			assignmentId: "gmail-check-2",
			allowedHosts: [GMAIL_API_HOST],
			allowedPathPrefixes: [GMAIL_MESSAGES_PATH],
			maxRequests: 1,
			ttlMs: 5_000,
			secretProvider: () => "super-secret-token",
		});
		nowMs += 5_000;
		await assert.rejects(
			() => expiring.withAuthorizedSecret(GMAIL_API_HOST, GMAIL_MESSAGES_PATH, async () => "late"),
			(err: unknown) => err instanceof JitGrantError && err.reason === "expired",
		);
	});
});

describe("bounded read-only Gmail checker", () => {
	it("fetches bounded metadata headers, excludes SPAM/TRASH/SENT, and sanitizes header values", async () => {
		const requests: Array<{ url: string; auth: string | null; redirect: string | undefined }> = [];
		const mockFetch: typeof fetch = async (input, init) => {
			const url = input instanceof URL ? input : new URL(String(input));
			const headers = new Headers(init?.headers);
			requests.push({
				url: url.toString(),
				auth: headers.get("Authorization"),
				redirect: init?.redirect,
			});

			if (url.pathname === GMAIL_MESSAGES_PATH) {
				return jsonResponse({
					messages: [{ id: "m1" }, { id: "m2" }],
					resultSizeEstimate: 2,
				});
			}
			if (url.pathname === `${GMAIL_MESSAGES_PATH}/m1`) {
				return jsonResponse({
					id: "m1",
					labelIds: ["INBOX", "UNREAD"],
					payload: {
						headers: [
							{ name: "From", value: "Alice\u0000 <alice@example.com>" },
							{ name: "Subject", value: "Urgent\r\n  invoice" },
							{ name: "Date", value: "Mon, 01 Jan 2026 10:00:00 +0000" },
						],
					},
				});
			}
			if (url.pathname === `${GMAIL_MESSAGES_PATH}/m2`) {
				return jsonResponse({
					id: "m2",
					labelIds: ["INBOX", "SPAM"],
					payload: {
						headers: [
							{ name: "From", value: "spam@example.com" },
							{ name: "Subject", value: "Buy now" },
							{ name: "Date", value: "Mon, 01 Jan 2026 10:05:00 +0000" },
						],
					},
				});
			}
			return new Response("not found", { status: 404 });
		};

		let requestedScope: string | undefined;
		const result = await checkGmail({
			connectionId: "conn-google-1",
			windowHours: 99, // must clamp to 25
			tokenProvider: ({ scope }) => {
				requestedScope = scope;
				return "ya29.test-readonly-token";
			},
			now: () => 1_700_000_000_000,
			fetch: mockFetch,
		});

		assert.equal(requestedScope, "gmail.readonly");
		assert.equal(result.ok, true);
		assert.equal(result.status, "attention");
		assert.equal(result.coverageGap, "");
		assert.equal(result.snapshot.windowHours, 25);
		assert.equal(result.snapshot.messages.length, 1);
		assert.equal(result.snapshot.messages[0]?.id, "m1");
		assert.equal(result.snapshot.messages[0]?.from, mailHeader("Alice\u0000 <alice@example.com>"));
		assert.equal(result.snapshot.messages[0]?.subject, "Urgent invoice");
		assert.equal(result.snapshot.unreadCount, 1);

		// Verify strict host, redirect: error, and bearer usage
		assert.equal(requests.length, 3);
		for (const req of requests) {
			assert.equal(new URL(req.url).hostname, GMAIL_API_HOST);
			assert.equal(req.redirect, "error");
			assert.equal(req.auth, "Bearer ya29.test-readonly-token");
		}
	});

	it("isolates recurring rule checks (persistLatest: false) so they NEVER overwrite the manual inbox snapshot", async () => {
		const store = createMailSnapshotStore();
		let phase: "manual" | "rule" = "manual";

		const mockFetch: typeof fetch = async (input) => {
			const url = input instanceof URL ? input : new URL(String(input));
			if (url.pathname === GMAIL_MESSAGES_PATH) {
				return jsonResponse({
					messages: phase === "manual" ? [{ id: "manual-1" }] : [{ id: "rule-1" }, { id: "rule-2" }],
				});
			}
			if (url.pathname === `${GMAIL_MESSAGES_PATH}/manual-1`) {
				return jsonResponse({
					id: "manual-1",
					labelIds: ["INBOX", "UNREAD"],
					payload: {
						headers: [
							{ name: "From", value: "operator@example.com" },
							{ name: "Subject", value: "Manual snapshot email" },
							{ name: "Date", value: "Mon, 01 Jan 2026 09:00:00 +0000" },
						],
					},
				});
			}
			if (url.pathname === `${GMAIL_MESSAGES_PATH}/rule-1`) {
				return jsonResponse({
					id: "rule-1",
					labelIds: ["INBOX", "UNREAD"],
					payload: {
						headers: [
							{ name: "From", value: "alerts@vendor.test" },
							{ name: "Subject", value: "Invoice overdue" },
							{ name: "Date", value: "Mon, 01 Jan 2026 11:00:00 +0000" },
						],
					},
				});
			}
			return jsonResponse({
				id: "rule-2",
				labelIds: ["INBOX"],
				payload: {
					headers: [
						{ name: "From", value: "newsletter@other.test" },
						{ name: "Subject", value: "Weekly digest" },
						{ name: "Date", value: "Mon, 01 Jan 2026 11:05:00 +0000" },
					],
				},
			});
		};

		// 1. Manual inbox snapshot (`persistLatest: true`)
		const manualResult = await checkGmail({
			connectionId: "conn-1",
			store,
			persistLatest: true,
			tokenProvider: () => "token-1",
			now: () => 1_700_000_000_000,
			fetch: mockFetch,
		});
		assert.equal(manualResult.ok, true);
		const savedBefore = store.read();
		assert.equal(savedBefore.state, "checked");
		assert.equal(savedBefore.messages.length, 1);
		assert.equal(savedBefore.messages[0]?.id, "manual-1");

		// 2. Recurring rule check (`runGmailRuleCheck` enforces `persistLatest: false`)
		phase = "rule";
		const ruleResult = await runGmailRuleCheck({
			connectionId: "conn-1",
			store,
			rule: {
				label: "Vendor Billing",
				senderContains: "vendor.test",
				subjectContains: "invoice",
				maxWindowHours: 12,
			},
			tokenProvider: () => "token-1",
			now: () => 1_700_000_300_000,
			fetch: mockFetch,
		});
		assert.equal(ruleResult.ok, true);
		assert.equal(ruleResult.status, "attention");
		assert.equal(ruleResult.matchedCount, 1);
		assert.equal(ruleResult.matchedMessages[0]?.id, "rule-1");

		// 3. Operator's stored manual snapshot is completely untouched!
		const savedAfter = store.read();
		assert.deepEqual(savedAfter, savedBefore);
	});

	it("reports an explicit coverageGap on HTTP 401 without leaking secrets or overwriting stored snapshot", async () => {
		const store = createMailSnapshotStore();
		const secretToken = "ya29.DO-NOT-LEAK-THIS-SECRET";

		const result = await checkGmail({
			connectionId: "conn-1",
			store,
			persistLatest: true,
			tokenProvider: () => secretToken,
			now: () => 1_700_000_000_000,
			fetch: async () => new Response(JSON.stringify({ error: "invalid_grant" }), { status: 401 }),
		});

		assert.equal(result.ok, false);
		assert.equal(result.status, "coverage-gap");
		assert.equal(result.reason, "unauthorized");
		assert.equal(result.matchedCount, 0);
		assert.match(result.coverageGap, /HTTP 401/);
		assert.equal(result.coverageGap.includes(secretToken), false);
		assert.equal(store.read().state, "empty");
	});

	it("reports an explicit coverageGap on network failure (never all-clear)", async () => {
		const result = await checkGmail({
			connectionId: "conn-1",
			tokenProvider: () => "token-1",
			now: () => 1_700_000_000_000,
			fetch: async () => {
				throw new TypeError("ECONNRESET");
			},
		});

		assert.equal(result.ok, false);
		assert.equal(result.status, "coverage-gap");
		assert.equal(result.reason, "network-error");
		assert.ok(result.coverageGap.length > 0);
	});

	it("reports an explicit coverageGap when Gmail response is truncated (nextPageToken present)", async () => {
		const result = await checkGmail({
			connectionId: "conn-1",
			tokenProvider: () => "token-1",
			now: () => 1_700_000_000_000,
			fetch: async (input) => {
				const url = input instanceof URL ? input : new URL(String(input));
				if (url.pathname === GMAIL_MESSAGES_PATH) {
					return jsonResponse({
						messages: [{ id: "m1" }],
						nextPageToken: "page-2-token",
					});
				}
				return jsonResponse({
					id: "m1",
					labelIds: ["INBOX"],
					payload: {
						headers: [
							{ name: "From", value: "nobody@example.com" },
							{ name: "Subject", value: "Unrelated" },
							{ name: "Date", value: "Mon, 01 Jan 2026 10:00:00 +0000" },
						],
					},
				});
			},
			rule: {
				label: "No Match Rule",
				senderContains: "ceo@company.test",
				subjectContains: "",
				maxWindowHours: 24,
			},
		});

		assert.equal(result.ok, true);
		assert.equal(result.snapshot.truncated, true);
		assert.equal(result.matchedCount, 0);
		// Even with 0 matches, truncation MUST be a coverage-gap, never idle!
		assert.equal(result.status, "coverage-gap");
		assert.match(result.coverageGap, /truncated/i);
	});

	it("reports an explicit coverageGap on oversized response (> 64 KiB)", async () => {
		const oversized = "x".repeat(70 * 1024);
		const result = await checkGmail({
			connectionId: "conn-1",
			tokenProvider: () => "token-1",
			now: () => 1_700_000_000_000,
			fetch: async () => new Response(JSON.stringify({ padding: oversized }), { status: 200 }),
		});

		assert.equal(result.ok, false);
		assert.equal(result.status, "coverage-gap");
		assert.equal(result.reason, "response-too-large");
		assert.match(result.coverageGap, /64 KiB/);
	});

	it("reports an explicit coverageGap when token is unavailable", async () => {
		const result = await checkGmail({
			connectionId: "conn-1",
			tokenProvider: () => undefined,
			now: () => 1_700_000_000_000,
		});

		assert.equal(result.ok, false);
		assert.equal(result.status, "coverage-gap");
		assert.equal(result.reason, "token-unavailable");
		assert.match(result.coverageGap, /token unavailable/i);
	});
});
