# Obo Gmail

Silence only means nothing needs you when there is evidence the check actually ran—if a token expired, a read failed, or results were truncated, you hear about the gap explicitly.

A native [Pi Roam](https://earendil.com/posts/pi-roam/) (`1.12+`) plugin for bounded, read-only **Gmail** checks and rule alerts with **honest silence** (`coverageGap`).

Part of the [Obo](https://github.com/mpuig/obo) (*on behalf of*) plugin family alongside [pi-roam-obo-vault](https://github.com/mpuig/pi-roam-obo-vault) and [pi-roam-obo-github](https://github.com/mpuig/pi-roam-obo-github).

## Install

Into a running Pi Roam (`1.12+`):

```sh
pi-roam plugin install https://github.com/mpuig/pi-roam-obo-gmail
```

## What it provides

- **Read-only Gmail rules (`obo.gmail.watch`)**: `Admin`-only rule configuration (`label`, `senderContains`, `subjectContains`, `maxWindowHours`) using `gmail.readonly` single-use JIT grants scoped to `gmail.googleapis.com`.
- **Isolated rule checks**: Recurring checks run with `persistLatest: false` so rule filters never overwrite the operator's manual inbox snapshot.
- **Honest silence (`obo.gmail.attention`)**: Raises a bounded Inbox notification when a rule matches or when a `coverageGap` occurs, without dumping raw credentials into agent context.
- **Agent toolset (`obo.gmail.tools`)**:
  - `obo__gmail__tools__read_status` — Read the latest bounded snapshot status and any active `coverageGap`.
  - `obo__gmail__tools__report_attention` — Raise a bounded `GmailAttentionRequest` in the Pi Roam Inbox.

## Develop

```sh
npm install --ignore-scripts
npm run format
npm run check
npm test
npm run test:page
```
