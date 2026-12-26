// The plugin's texts people read: its ticks' labels, its kind's and view's titles, its button.

import { gmailPlugin } from "./plugin.ts";

export const messages = gmailPlugin.messages({
	en: {
		kindTitle: "Counter",
		view: "Count",
		tickRead: "Read",
		tickWrite: "Count",
		increment: "+1",
	},
	de: {
		kindTitle: "Zähler",
		view: "Stand",
		tickRead: "Lesen",
		tickWrite: "Zählen",
		increment: "+1",
	},
});
