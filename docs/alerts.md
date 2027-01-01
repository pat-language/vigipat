# Alerts and acknowledgements

The server posts on one Zulip stream (`security`), one topic per
machine and the topic `digest`, and e-mails the escalations
(docs/deploy.md for the settings).

## The unit: a machine and an action

A machine's findings at MAJOR and above are grouped by what fixes them
(src/alerts.pat):

- **an upgrade of a package**: `app1 : mettre à jour nginx vers X
  (corrige 13 vulnérabilités : CVE-… (CRITICAL), … et 8 moindres)`. X is
  the highest fixed version among them; the count is every finding the
  upgrade fixes, the named ones those at MAJOR and above;
- **a reboot** into the installed kernel: one alert per machine;
- **no fix released**: one alert per package.

The group's level is the highest of its findings. An alert is raised
when its group appears, or its level rises; it is closed when the group
disappears (said on Zulip when the alert had been posted). It is not
repeated while unchanged. The state is `<data>/alerts.json`; closed
alerts are kept 30 days.

| Level | Zulip | E-mail |
|---|---|---|
| CRITICAL | at once (`🚨 CRITIQUE`), again every `repeat_hours` until acknowledged or resolved | once, after `escalate_hours` unacknowledged |
| MAJOR | the daily digest (`Digest du jour`), when new or changed since the last one; the others open counted on one line; no digest when nothing is new; with `digest_at = ""`, the dashboard only | — |
| MINOR | the vulnerabilities: none (dashboard, `vigipat report`); the attacks: at once | — |
| INFO | none (dashboard, `vigipat report`): the bans vigipat makes are INFO | — |
| ACKNOWLEDGE | at once (`❓ À ACQUITTER`) | when not acknowledged within the rule's delay, as it turns CRITICAL |

Every message is short: the action first, then the reasons (the level
rules', in English). A CRITICAL message and an event to acknowledge end
with how to acknowledge it (`Acquitter : une réaction, une réponse
citant ce message, ou « ack A1 ».`): there the acknowledgement stops the
repeats and the e-mail, or confirms the change. The other messages (the
digest, MAJOR and MINOR attacks, their summary, a resolution) carry no
such line; an acknowledgement of one of them is recorded all the same.
`language = "en"` gives English.

`zulip_min_level` (`[alerts]`, `MINOR` by default) is the lowest level
posted on Zulip: `INFO` posts the bans too, `MAJOR` or `CRITICAL` keep
the lower ones on the dashboard. The digest and the events to
acknowledge are posted whatever it says.

## Security events and ACKNOWLEDGE

An event is a rare, sensitive change that may be legitimate
(src/events.pat). From the profiles, comparing each with the machine's
previous one (the first profile is the baseline):

| kind | when |
|---|---|
| `admin_added` | an account joins sudo, wheel, admin or root |
| `root_key_added` | an ssh key is authorized for root |
| `key_added` | an ssh key is authorized for another account |
| `port_opened` | protocols and ports become reachable: they start listening beyond the loopback, or the host firewall opens them |
| `port_filtered` | protocols and ports start listening beyond the loopback, and the host firewall does not open them |
| `port_closed` | protocols and ports stop listening beyond the loopback, or the host firewall closes them |
| `login_added` | an account able to log in appears |

A port no rule of the host firewall accepts is `port_filtered`: only
the sources the firewall accepts whole (the VPN) reach it. The event is
kept in `events.jsonl` and asks for nothing, unless an `[[acknowledge]]`
rule names its kind. Veeam's agent on bastion, listening on `*` during a
backup, is one. The port becomes `port_opened` the day a rule opens it. A
port opened to given sources only, one on a machine whose firewall could
not be read and one Docker publishes (`docker-proxy`: its traffic passes
beside the firewall's input rules) are `port_opened`. The machine's
declared reach and `internet_ports` come before the firewall's answer. A
rule that accepts a whole interface without naming a port is not in the
profiles: declare the machine's `reach` there.

The port events are one per service, the processes holding the ports
(`unknown process` for the kernel's, as nfsd's): one alert lists them,
consecutive ones as a range (`bastion : tcp/111, udp/111 listening on
0.0.0.0 (rpcbind)`). A port that opens for a service whose alert waits
for its acknowledgement joins that alert. Once every port an alert
names stopped listening or was closed by the firewall, the alert closes by itself while it waits,
with `✅ Résolu : …` and the closing in its topic: the change was undone,
there is nothing left to acknowledge.

From the Microsoft 365 audit log, the connector (docs/m365.md) makes
`m365_...` events: an administrator's sign-in, a role given, an
application consented to, a mailbox that forwards, Microsoft's own
alerts at Medium or High.

An event has a source (`profile` or `m365`), a kind, the machine (or
the tenant: `[m365] name`), a subject, a detail and a time. All events are kept in
`<data>/events.jsonl`.

An `[[acknowledge]]` rule matches events by kind, optionally by machine
(`hosts`) and by a text in the subject or detail (`contains`); it names
the users who may acknowledge (Zulip e-mails) and a delay. The first
rule that matches posts the event.

**Acknowledging.** An allowed user adds the `ack_emoji` reaction to the
alert's message (when `ack_emoji` is empty, no reaction acknowledges),
replies quoting it, or writes `ack A12` anywhere on the stream. The server reads the stream's events
through a Zulip event queue (`POST /api/v1/register`, then `GET
/api/v1/events` long-polled), records who and when, and answers in the
topic: `[A12] acquitté par Alice.` A user who may not: `[A12] Mallory ne
peut pas acquitter la règle root-key.` A user is known by the address
Zulip gives the bot (`delivery_email` when visible, else `email`).

One `ack` acknowledges several alerts: ids and ranges follow it,
separated by spaces or commas (`ack A34-A43`, `ack A34-43`, `ack A34
A36, A40`, `ack A34-A40 A43`), up to the first other word. A range
holds 200 alerts at most; a range that goes backwards or is longer is
answered as not understood. Each alert goes through the same check of
who may acknowledge it. The answer is one message per topic:
`A34-A43 acquittées par Alice.`, then each refusal with its rule, then
what was not understood.

When one delivery (one tick of the scheduler) posts two alerts or more
to acknowledge (CRITICAL, reminders, events to acknowledge) in one
topic, one more message follows them: `Acquitter les 10 d'un coup :
« ack A34-A43 »` (`Acknowledge all 10 at once: `ack A34-A43``). Each
alert's own message keeps its line.

**From the dashboard.** The page `/alerts` lists the alerts waiting
for an acknowledgement (open, CRITICAL or ACKNOWLEDGE, not
acknowledged), each with who may acknowledge it. A user with the
permission `acks` acknowledges one with its button, or several with
their boxes and `acknowledge selected`. The lists of who may are Zulip
e-mails (a rule's `users`, `ack_users`); a dashboard user is known by
its own Zulip e-mail (`vigipat user add NAME --can ... --zulip EMAIL`,
or the settings' page for an administrator). The user may acknowledge
an alert whose list is empty or holds its e-mail; a user without an
e-mail and with every permission may acknowledge any. The page says why
an alert is refused. The acknowledgement is recorded as `NAME
(dashboard)`, stops the repeats and the e-mail as one on Zulip does, and
is answered on Zulip in the alert's topic at the scheduler's next tick
(`[A12] acquitté par alice (dashboard).`).

An acknowledged event is closed. An acknowledged CRITICAL vulnerability
stays open, without repeats or escalation, until fixed; it is
acknowledged anew if its level rises again. `ack_users` lists who may
acknowledge CRITICAL vulnerabilities (no one when empty: default-deny;
set it to the operators' e-mails).

## Attack alerts

The logs' correlation (docs/logs.md) raises attack alerts: source
`attack`, the machine (or `fleet` for a brute force spread over several
machines), the kind and the subject (an address, or `user@address`).
A CRITICAL one (a login after failures, a login after a scan) follows
the CRITICAL flow. A scan raises no alert: the scanner is banned
silently. A
MAJOR or MINOR one is posted at once and closes itself after a day (a
brute force, which records a ban, is INFO: on the dashboard); the
digest leaves them out. The same alert open is not posted again. An
`[[acknowledge]]` rule whose `events` names the kind turns it into an
event to acknowledge. Past `brute_alerts_per_hour` brute force posts in
an hour, the next ones are gathered into one summary message.

## The scheduler

Every 15 s, inside `vigipat server`: the events of the profiles
received go to the rules; the logs' new events are correlated, the
bans updated and the attack alerts posted; the feeds are fetched and loaded at
`feeds_at`; every machine is re-assessed after a load and after
profiles were received, its alerts reconciled and the dashboard
written; the clock runs (repeats, delays, escalations); the digest is
made at `digest_at`. The heavy work runs on the thread pool, beside the
listeners and the Zulip reader.

A Zulip post that fails is logged and counts as posted: the CRITICAL
alert is tried again at its next repetition, and the e-mail escalation
runs on its own clock.

`vigipat alerts preview --config FILE` prints what would be posted now
from the stored profiles and the alerts' state, without changing it.
