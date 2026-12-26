// The obo.gmail web facet: configuration view for Gmail watches, native Inbox form for GmailAttentionRequest,
// and English/German translations.

import { Button, Field, Heading, Input, Notice, Stack, Text } from "@earendil-works/elanor-react";
import { defineFacet, Translations } from "@earendil-works/pi-roam/v1";
import {
	CheckRow,
	ErrorLine,
	InboxIcon,
	requestForm,
	type ThingViewProps,
	thingPage,
	useAction,
	useMessages,
} from "@earendil-works/pi-roam/v1/web";
import { switchesPage } from "@earendil-works/pi-roam/v1/web/harness";
import { useState } from "react";
import { GMAIL_SWITCHES, GmailAttentionRequest, GmailToolsKind, GmailWatchKind, GmailWatchView } from "./contract.ts";
import { messages } from "./messages.ts";

const WATCH_READ = [
	"label",
	"senderContains",
	"subjectContains",
	"maxWindowHours",
	"connectionId",
	"intervalMinutes",
	"lastCheckedAt",
	"matchedCount",
	"coverageGap",
	"status",
] as const;

export default defineFacet((_host, self) => {
	thingPage(self, GmailWatchKind, {
		title: messages.message("kindTitle"),
		icon: InboxIcon,
		configuration: true,
		views: [
			{
				id: GmailWatchView,
				title: messages.message("view"),
				area: "main",
				component: GmailWatchScreen,
				read: WATCH_READ,
			},
		],
	});
	requestForm(self, GmailAttentionRequest);
	switchesPage(self, GmailToolsKind, {
		makeRow: CheckRow,
		title: messages.message("toolsTitle"),
		icon: InboxIcon,
		switches: GMAIL_SWITCHES,
		note: messages.message("toolsNote"),
		hiddenLine: messages.message("toolsHidden"),
		labels: {
			read_status: { label: messages.message("toolReadStatus") },
			report_attention: { label: messages.message("toolReportAttention") },
		},
	});
	self.contribute(Translations, messages.translations);
});

function formatTimestamp(ms: number, neverLabel: string): string {
	if (ms <= 0) return neverLabel;
	return new Date(ms).toISOString();
}

/** Shows a Gmail watch's honest read-only status, coverage gap banner when present, and rule controls for Admins. */
function GmailWatchScreen({ held }: ThingViewProps<typeof GmailWatchKind, typeof WATCH_READ>) {
	const {
		label,
		senderContains,
		subjectContains,
		maxWindowHours,
		connectionId,
		intervalMinutes,
		lastCheckedAt,
		matchedCount,
		coverageGap,
		status,
	} = held.data;
	const edit = held.can.edit;
	const action = useAction(held);
	const { t } = useMessages(messages);

	const [draftLabel, setDraftLabel] = useState<string>();
	const [draftSender, setDraftSender] = useState<string>();
	const [draftSubject, setDraftSubject] = useState<string>();
	const [draftWindow, setDraftWindow] = useState<string>();
	const [draftConnectionId, setDraftConnectionId] = useState<string>();
	const [draftIntervalMinutes, setDraftIntervalMinutes] = useState<string>();

	const shownLabel = draftLabel ?? label;
	const shownSender = draftSender ?? senderContains;
	const shownSubject = draftSubject ?? subjectContains;
	const shownWindow = draftWindow ?? String(maxWindowHours);
	const shownConnectionId = draftConnectionId ?? connectionId;
	const shownIntervalMinutes = draftIntervalMinutes ?? String(intervalMinutes);
	const hasDraft =
		draftLabel !== undefined ||
		draftSender !== undefined ||
		draftSubject !== undefined ||
		draftWindow !== undefined ||
		draftConnectionId !== undefined ||
		draftIntervalMinutes !== undefined;

	const statusText =
		status === "coverage-gap"
			? t("statusCoverageGap")
			: status === "attention"
				? t("statusAttention")
				: t("statusIdle");

	const saveRule = async () => {
		if (edit === undefined) return;
		const parsedWindow = Number.parseInt(shownWindow, 10);
		const boundedWindow = Number.isFinite(parsedWindow) ? Math.max(1, Math.min(25, parsedWindow)) : maxWindowHours;
		const parsedInterval = Number.parseInt(shownIntervalMinutes, 10);
		const boundedInterval = Number.isFinite(parsedInterval)
			? parsedInterval <= 0
				? 0
				: Math.max(15, Math.min(1440, parsedInterval))
			: intervalMinutes;
		const result = await action.run((ctx) =>
			edit.updateRule(
				{
					label: shownLabel,
					senderContains: shownSender,
					subjectContains: shownSubject,
					maxWindowHours: boundedWindow,
					connectionId: shownConnectionId.trim(),
					intervalMinutes: boundedInterval,
				},
				ctx,
			),
		);
		if (result.kind === "done") {
			setDraftLabel(undefined);
			setDraftSender(undefined);
			setDraftSubject(undefined);
			setDraftWindow(undefined);
			setDraftConnectionId(undefined);
			setDraftIntervalMinutes(undefined);
		}
	};

	const checkNow = async () => {
		if (edit === undefined) return;
		await action.run((ctx) => edit.runCheck(ctx));
	};

	const refreshSnapshot = async () => {
		if (edit === undefined) return;
		await action.run((ctx) => edit.refreshSnapshot(ctx));
	};

	return (
		<Stack gap="medium">
			{(coverageGap.length > 0 || status === "coverage-gap") && (
				<Notice.Root data-gmail-coverage-gap semantic="warning">
					<Notice.Icon />
					<Notice.Title>{`${t("coverageGapHeading")}: ${coverageGap || t("statusCoverageGap")}`}</Notice.Title>
				</Notice.Root>
			)}

			<Stack gap="xSmall">
				<Heading level={3}>{t("statusHeading")}</Heading>
				<Text data-gmail-status={status}>{statusText}</Text>
				<Text data-gmail-last-checked={lastCheckedAt}>
					{t("lastChecked")}: {formatTimestamp(lastCheckedAt, t("neverChecked"))}
				</Text>
				<Text data-gmail-matched-count={matchedCount}>
					{t("matchedCount")}: {matchedCount}
				</Text>
			</Stack>

			<Stack gap="small">
				<Heading level={3}>{t("ruleHeading")}</Heading>
				<Text>{t("ruleHelp")}</Text>

				{edit === undefined ? (
					<Stack gap="xSmall">
						<Text>
							{t("labelField")}: {label}
						</Text>
						<Text>
							{t("senderField")}: {senderContains || t("anyValue")}
						</Text>
						<Text>
							{t("subjectField")}: {subjectContains || t("anyValue")}
						</Text>
						<Text>
							{t("windowHoursField")}: {maxWindowHours}
						</Text>
						<Text>
							{t("connectionIdField")}: {connectionId || t("autoConnection")}
						</Text>
						<Text>
							{t("intervalMinutesField")}: {intervalMinutes > 0 ? `${intervalMinutes} min` : t("manualOnly")}
						</Text>
					</Stack>
				) : (
					<Stack gap="small">
						<Field.Root>
							<Field.Label>{t("labelField")}</Field.Label>
							<Input
								data-gmail-label-input
								value={shownLabel}
								onChange={(event) => setDraftLabel(event.currentTarget.value)}
							/>
						</Field.Root>
						<Field.Root>
							<Field.Label>{t("senderField")}</Field.Label>
							<Input
								data-gmail-sender-input
								value={shownSender}
								onChange={(event) => setDraftSender(event.currentTarget.value)}
							/>
						</Field.Root>
						<Field.Root>
							<Field.Label>{t("subjectField")}</Field.Label>
							<Input
								data-gmail-subject-input
								value={shownSubject}
								onChange={(event) => setDraftSubject(event.currentTarget.value)}
							/>
						</Field.Root>
						<Field.Root>
							<Field.Label>{t("windowHoursField")}</Field.Label>
							<Input
								data-gmail-window-input
								type="text"
								inputMode="numeric"
								value={shownWindow}
								onChange={(event) => setDraftWindow(event.currentTarget.value)}
							/>
						</Field.Root>
						<Field.Root>
							<Field.Label>{t("connectionIdField")}</Field.Label>
							<Input
								data-gmail-connection-input
								value={shownConnectionId}
								onChange={(event) => setDraftConnectionId(event.currentTarget.value)}
							/>
						</Field.Root>
						<Field.Root>
							<Field.Label>{t("intervalMinutesField")}</Field.Label>
							<Input
								data-gmail-interval-input
								type="text"
								inputMode="numeric"
								value={shownIntervalMinutes}
								onChange={(event) => setDraftIntervalMinutes(event.currentTarget.value)}
							/>
						</Field.Root>
						<Stack direction="row" gap="small">
							<Button data-gmail-save-rule disabled={!hasDraft} pending={action.pending} onClick={saveRule}>
								{t("saveRule")}
							</Button>
							<Button data-gmail-check-now pending={action.pending} onClick={checkNow}>
								{t("checkNow")}
							</Button>
							<Button data-gmail-refresh-snapshot pending={action.pending} onClick={refreshSnapshot}>
								{t("refreshSnapshot")}
							</Button>
						</Stack>
					</Stack>
				)}
				<ErrorLine text={action.error} />
			</Stack>
		</Stack>
	);
}
