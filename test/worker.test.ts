// Worker facet and agent tool tests for obo.gmail (`GmailToolsKind`, `obo__gmail__tools__read_status`,
// and `obo__gmail__tools__report_attention`):
// - Unit tests for bounded, secret-free reading of ~/.obo-mail/latest.json
// - End-to-end Pi Roam harness tests with Code Mode on a faux model: reading status, raising GmailAttentionRequest,
//   rejecting credential leakage, and toggling tool switches via GmailToolsKind.

import assert from "node:assert/strict";
import { cp, mkdtemp, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, beforeEach, describe, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as context, RequestInbox, Workspace } from "@earendil-works/pi-roam/v1";
import {
	owner,
	TEST_MODEL_PROVIDER,
	type TestHarness,
	type TestServer,
	testHarness,
	testServer,
} from "@earendil-works/pi-roam/v1/testing";
import { fauxAssistantMessage, fauxText, fauxToolCall } from "@earendil-works/pi-roam/v1/worker";
import { GMAIL_TOOL_READ_STATUS, GMAIL_TOOL_REPORT_ATTENTION, GmailToolsKind } from "../contract.ts";
import { MAX_SNAPSHOT_BYTES } from "../lib/mail-store.ts";
import { readLatestGmailStatus } from "../worker.ts";

const ROOT = fileURLToPath(new URL("../", import.meta.url));

function parseCodeModeJson(text: string): Record<string, unknown> {
	const start = text.indexOf("{");
	assert.ok(start >= 0, `expected JSON object in tool output: ${text}`);
	return JSON.parse(text.slice(start)) as Record<string, unknown>;
}

describe("readLatestGmailStatus", () => {
	let tempDir: string;

	beforeEach(async () => {
		tempDir = await mkdtemp(join(tmpdir(), "obo-gmail-worker-test-"));
	});

	afterEach(async () => {
		await rm(tempDir, { recursive: true, force: true });
	});

	it("returns bounded status metadata for a valid snapshot without exposing connectionId or headers", async () => {
		const snapshotPath = join(tempDir, "latest.json");
		await writeFile(
			snapshotPath,
			JSON.stringify({
				state: "checked",
				checkedAt: 1_700_000_000_000,
				connectionId: "conn-private-1",
				windowHours: 12,
				messages: [
					{
						id: "msg1",
						from: "alice@example.com",
						subject: "Sensitive subject",
						date: "Mon, 01 Jan 2026 10:00:00 +0000",
						unread: true,
					},
					{
						id: "msg2",
						from: "bob@example.com",
						subject: "Status update",
						date: "Mon, 01 Jan 2026 11:00:00 +0000",
						unread: false,
					},
				],
				unreadCount: 1,
				truncated: false,
			}),
			"utf8",
		);

		const status = await readLatestGmailStatus(snapshotPath);
		assert.deepEqual(status, {
			state: "checked",
			checkedAt: 1_700_000_000_000,
			windowHours: 12,
			messageCount: 2,
			unreadCount: 1,
			truncated: false,
			coverageGap: "",
		});
		const serialized = JSON.stringify(status);
		assert.equal(serialized.includes("conn-private-1"), false);
		assert.equal(serialized.includes("Sensitive subject"), false);
	});

	it("reports coverage-gap when the snapshot is truncated", async () => {
		const snapshotPath = join(tempDir, "latest.json");
		await writeFile(
			snapshotPath,
			JSON.stringify({
				state: "checked",
				checkedAt: 1_700_000_000_000,
				connectionId: "conn-1",
				windowHours: 24,
				messages: [],
				unreadCount: 0,
				truncated: true,
			}),
			"utf8",
		);

		const status = await readLatestGmailStatus(snapshotPath);
		assert.equal(status.state, "coverage-gap");
		assert.equal(status.truncated, true);
		assert.match(status.coverageGap, /truncated/i);
	});

	it("reports empty with honest coverageGap when snapshot file is missing or empty", async () => {
		const missing = await readLatestGmailStatus(join(tempDir, "does-not-exist.json"));
		assert.equal(missing.state, "empty");
		assert.equal(missing.checkedAt, 0);
		assert.equal(missing.messageCount, 0);
		assert.match(missing.coverageGap, /No Gmail snapshot found/i);

		const emptyPath = join(tempDir, "empty.json");
		await writeFile(emptyPath, JSON.stringify({ state: "empty", messages: [] }), "utf8");
		const empty = await readLatestGmailStatus(emptyPath);
		assert.equal(empty.state, "empty");
		assert.match(empty.coverageGap, /empty/i);
	});

	it("reports coverage-gap on oversized, malformed, or secret-bearing snapshots without leaking content", async () => {
		const oversizedPath = join(tempDir, "oversized.json");
		await writeFile(oversizedPath, "x".repeat(MAX_SNAPSHOT_BYTES + 1024), "utf8");
		const oversized = await readLatestGmailStatus(oversizedPath);
		assert.equal(oversized.state, "coverage-gap");
		assert.match(oversized.coverageGap, /128 KiB/);

		const malformedPath = join(tempDir, "malformed.json");
		await writeFile(malformedPath, "{not-json ya29.SUPER-SECRET-TOKEN", "utf8");
		const malformed = await readLatestGmailStatus(malformedPath);
		assert.equal(malformed.state, "coverage-gap");
		assert.equal(malformed.coverageGap.includes("ya29.SUPER-SECRET-TOKEN"), false);

		const extraKeyPath = join(tempDir, "extra.json");
		await writeFile(
			extraKeyPath,
			JSON.stringify({
				state: "checked",
				checkedAt: 1_700_000_000_000,
				connectionId: "conn-1",
				windowHours: 24,
				messages: [],
				unreadCount: 0,
				truncated: false,
				accessToken: "ya29.DO-NOT-LEAK",
			}),
			"utf8",
		);
		const invalidSnapshot = await readLatestGmailStatus(extraKeyPath);
		assert.equal(invalidSnapshot.state, "coverage-gap");
		assert.match(invalidSnapshot.coverageGap, /schema validation/i);
		assert.equal(invalidSnapshot.coverageGap.includes("ya29.DO-NOT-LEAK"), false);
	});
});

describe("GmailToolsKind worker facet", () => {
	let tempDir: string;
	let stagedPluginDir: string;
	let previousEnvPath: string | undefined;
	let t: TestServer;
	let h: TestHarness;

	beforeEach(async () => {
		tempDir = await mkdtemp(join(tmpdir(), "obo-gmail-harness-test-"));
		stagedPluginDir = join(tempDir, "plugin");
		// Stage the plugin outside its own node_modules (matching how Pi Roam loads installed plugins).
		await cp(ROOT, stagedPluginDir, {
			recursive: true,
			filter: (src) => {
				const rel = src.slice(ROOT.length).replace(/^\/+/, "");
				return (
					rel === "" || (!rel.startsWith("node_modules") && !rel.startsWith(".git") && !rel.startsWith("test"))
				);
			},
		});

		previousEnvPath = process.env.OBO_MAIL_LATEST_PATH;
		const snapshotPath = join(tempDir, "latest.json");
		await writeFile(
			snapshotPath,
			JSON.stringify({
				state: "checked",
				checkedAt: 1_700_000_123_000,
				connectionId: "conn-test",
				windowHours: 6,
				messages: [
					{
						id: "m1",
						from: "billing@vendor.test",
						subject: "Invoice due",
						date: "Mon, 01 Jan 2026 10:00:00 +0000",
						unread: true,
					},
				],
				unreadCount: 1,
				truncated: false,
			}),
			"utf8",
		);
		process.env.OBO_MAIL_LATEST_PATH = snapshotPath;

		t = await testServer({ plugins: [stagedPluginDir, TEST_MODEL_PROVIDER] }, context);
		h = await testHarness(t, { plugins: [stagedPluginDir] }, context);
	});

	afterEach(async () => {
		try {
			await h?.close(context);
		} finally {
			await t?.close(context);
			if (previousEnvPath === undefined) {
				delete process.env.OBO_MAIL_LATEST_PATH;
			} else {
				process.env.OBO_MAIL_LATEST_PATH = previousEnvPath;
			}
			await rm(tempDir, { recursive: true, force: true });
		}
	});

	it("runs read_status and report_attention in Code Mode and raises a native Inbox attention request", async () => {
		assert.equal(GMAIL_TOOL_READ_STATUS, "obo__gmail__tools__read_status");
		assert.equal(GMAIL_TOOL_REPORT_ATTENTION, "obo__gmail__tools__report_attention");

		h.respond([
			fauxAssistantMessage(
				[
					fauxToolCall("codemode", {
						code:
							"const status = await tools.obo__gmail__tools__read_status({}); " +
							"const receipt = await tools.obo__gmail__tools__report_attention({ " +
							'  watchLabel: "Billing", status: "attention", matchedCount: status.messageCount, checkedAt: status.checkedAt ' +
							"}); " +
							"return { status, receipt };",
					}),
				],
				{ stopReason: "toolUse" },
			),
			fauxAssistantMessage([fauxText("Checked Gmail status and raised an attention alert.")]),
		]);

		const run = await h.ask("Check Gmail status and alert if unread.", context);
		assert.equal(run.status, "done");

		const output = parseCodeModeJson(h.results()[0]!.text);
		assert.deepEqual(output.status, {
			state: "checked",
			checkedAt: 1_700_000_123_000,
			windowHours: 6,
			messageCount: 1,
			unreadCount: 1,
			truncated: false,
			coverageGap: "",
		});

		const receipt = output.receipt as { request: string; status: string };
		assert.equal(typeof receipt.request, "string");
		assert.ok(receipt.request.length > 0);
		assert.equal(receipt.status, "open");

		// Confirm the GmailAttentionRequest is visible in the owner's Inbox.
		const principal = await owner(t, context);
		const foundInInbox = await t.host.root(
			async (ctx) => {
				const inbox = await ctx.get(RequestInbox, {});
				const page = await inbox.actionablePage({ limit: 20 }, ctx);
				return page.rows.find((item) => item.request === receipt.request);
			},
			context,
			{ principal },
		);
		assert.ok(foundInInbox !== undefined, "raised GmailAttentionRequest appears in Pi Roam Inbox");
		assert.equal(foundInInbox.type, "obo.gmail.attention");
		assert.match(foundInInbox.why, /Billing/);
	});

	it("rejects credential-like strings in report_attention", async () => {
		h.respond([
			fauxAssistantMessage(
				[
					fauxToolCall("codemode", {
						code:
							"return await tools.obo__gmail__tools__report_attention({ " +
							'  watchLabel: "Ops", status: "coverage-gap", matchedCount: 0, ' +
							'  coverageGap: "Failed with Bearer ya29.SECRET-TOKEN-12345" ' +
							"});",
					}),
				],
				{ stopReason: "toolUse" },
			),
			fauxAssistantMessage([fauxText("Refused.")]),
		]);

		await h.ask("Report failure.", context);
		const text = h.results().at(-1)!.text;
		assert.match(text, /must not contain tokens or credentials/i);
		assert.equal(text.includes("ya29.SECRET-TOKEN-12345"), false);
	});

	it("honors GmailToolsKind switches when read_status is switched off", async () => {
		// As the owner (Admin), override GmailToolsKind in this session's workspace with read_status switched off.
		const principal = await owner(t, context);
		await t.host.root(
			async (ctx) => {
				const ws = await ctx.get(Workspace, { workspace: h.workspace });
				await ws.makeThing!(
					{
						kind: GmailToolsKind.name,
						name: "Gmail tools override",
						input: { disabled: ["read_status"] },
					},
					ctx,
				);
			},
			context,
			{ principal },
		);

		// In the next turn, read_status is no longer available in Code Mode, while report_attention still is.
		h.respond([
			fauxAssistantMessage(
				[
					fauxToolCall("codemode", {
						code:
							"return { " +
							'  hasReadStatus: "obo__gmail__tools__read_status" in tools, ' +
							'  hasReportAttention: "obo__gmail__tools__report_attention" in tools ' +
							"};",
					}),
				],
				{ stopReason: "toolUse" },
			),
			fauxAssistantMessage([fauxText("Checked switches.")]),
		]);
		const checkRun = await h.ask("Which Gmail tools are available?", context);
		assert.equal(checkRun.status, "done");
		const availability = parseCodeModeJson(h.results().at(-1)!.text);
		assert.deepEqual(availability, {
			hasReadStatus: false,
			hasReportAttention: true,
		});
	});
});
