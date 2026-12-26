// Server contract tests for obo.gmail (`GmailWatchKind`): Admin creates, updates rules, records check outcomes,
// and triggers read-only checks; Viewer reads all state and cannot mutate; Participant cannot edit.

import assert from "node:assert/strict";
import { afterEach, beforeEach, it } from "node:test";
import { fileURLToPath } from "node:url";
import { BACKGROUND_CONTEXT as context, until } from "@earendil-works/pi-roam/v1";
import { type KindServer, kindServer, within } from "@earendil-works/pi-roam/v1/testing";
import { GmailWatchKind } from "../contract.ts";
import { gmailPlugin } from "../plugin.ts";
import gmailServer from "../server.ts";

const ROOT = fileURLToPath(new URL("../", import.meta.url));

let k: KindServer<typeof GmailWatchKind>;
beforeEach(async () => {
	k = await kindServer({ name: gmailPlugin.name, root: ROOT, server: gmailServer }, GmailWatchKind, context);
});
afterEach(() => k.close());

it("lets an Admin create a watch with initial rule input, update rule, and record check outcomes", async () => {
	const ada = await k.person("Ada");
	const watch = await k.thingIn(k.pi, "Security Alerts", {
		label: "Security Alerts",
		senderContains: "security@example.com",
		subjectContains: "urgent",
		maxWindowHours: 12,
	});
	await k.role(k.pi, watch, { kind: "person", person: ada.person }, "admin");

	await k.holding(ada, k.pi, watch, async (ref, ctx) => {
		await until(ref.label!, (v) => v === "Security Alerts", within("initial label", ctx));
		await until(ref.senderContains!, (v) => v === "security@example.com", within("initial sender", ctx));
		await until(ref.subjectContains!, (v) => v === "urgent", within("initial subject", ctx));
		await until(ref.maxWindowHours!, (v) => v === 12, within("initial window", ctx));
		await until(ref.status!, (v) => v === "idle", within("initial status", ctx));

		await ref.updateRule!(
			{
				label: "Billing",
				senderContains: "billing@vendor.test",
				subjectContains: "invoice",
				maxWindowHours: 24,
			},
			ctx,
		);
		await until(ref.label!, (v) => v === "Billing", within("updated label", ctx));
		await until(ref.senderContains!, (v) => v === "billing@vendor.test", within("updated sender", ctx));
		await until(ref.subjectContains!, (v) => v === "invoice", within("updated subject", ctx));
		await until(ref.maxWindowHours!, (v) => v === 24, within("updated window", ctx));

		await ref.recordCheck!(
			{
				checkedAt: 1_700_000_000_000,
				matchedCount: 2,
				coverageGap: "",
				status: "attention",
			},
			ctx,
		);
		await until(ref.status!, (v) => v === "attention", within("attention status", ctx));
		await until(ref.matchedCount!, (v) => v === 2, within("matched count", ctx));
		await until(ref.lastCheckedAt!, (v) => v === 1_700_000_000_000, within("checkedAt", ctx));

		// Recording a non-empty coverageGap forces honest coverage-gap status even if caller passed idle.
		await ref.recordCheck!(
			{
				checkedAt: 1_700_000_060_000,
				matchedCount: 0,
				coverageGap: "Token expired (HTTP 401)",
				status: "idle",
			},
			ctx,
		);
		await until(ref.status!, (v) => v === "coverage-gap", within("coverage-gap status", ctx));
		await until(ref.coverageGap!, (v) => v === "Token expired (HTTP 401)", within("coverage gap text", ctx));
	});
});

it("honestly records a coverage-gap when runCheck executes without a vault token", async () => {
	const ada = await k.person("Ada");
	const watch = await k.thingIn(k.pi);
	await k.role(k.pi, watch, { kind: "person", person: ada.person }, "admin");

	await k.holding(ada, k.pi, watch, async (ref, ctx) => {
		await ref.runCheck!(ctx);
		await until(ref.status!, (v) => v === "coverage-gap", within("honest coverage gap", ctx));
		await until(ref.coverageGap!, (v) => v.includes("Gmail token unavailable"), within("gap reason", ctx));
		await until(ref.matchedCount!, (v) => v === 0, within("zero matches", ctx));
		await until(ref.lastCheckedAt!, (v) => v > 0, within("checked timestamp", ctx));
	});
});

it("lets a Viewer read watch config and status, and denies edit methods to Viewer and Participant", async () => {
	const viewerPerson = await k.person("Viewer");
	const participantPerson = await k.person("Participant");
	const watch = await k.thingIn(k.pi, "Ops", { label: "Ops", maxWindowHours: 6 });

	await k.role(k.pi, watch, { kind: "person", person: viewerPerson.person }, "viewer");
	await k.holding(viewerPerson, k.pi, watch, async (ref, ctx) => {
		assert.equal(ref.updateRule, undefined);
		assert.equal(ref.recordCheck, undefined);
		assert.equal(ref.runCheck, undefined);
		assert.equal(ref.refreshSnapshot, undefined);
		await until(ref.label!, (v) => v === "Ops", within("viewer label", ctx));
		await until(ref.maxWindowHours!, (v) => v === 6, within("viewer window", ctx));
		await until(ref.connectionId!, (v) => v === "", within("viewer connectionId", ctx));
		await until(ref.intervalMinutes!, (v) => v === 0, within("viewer intervalMinutes", ctx));
		await until(ref.status!, (v) => v === "idle", within("viewer status", ctx));
	});

	await k.role(k.pi, watch, { kind: "person", person: participantPerson.person }, "participant");
	await k.holding(participantPerson, k.pi, watch, async (ref) => {
		assert.equal(ref.updateRule, undefined);
		assert.equal(ref.recordCheck, undefined);
		assert.equal(ref.runCheck, undefined);
		assert.equal(ref.refreshSnapshot, undefined);
	});
});
