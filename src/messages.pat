"""The alerts' words: Zulip messages and e-mails, in French or English
(`[alerts] language`). Short, the action first, then the reasons. The
reasons themselves come from the level rules, in English."""

from alerts import Alert, Notice, AckResult, id_ranges

# the vulnerabilities named in a message; beyond, a count
MAX_NAMED = 5

def local_time(t: float) -> str:
    """A time as the server's local clock shows it.

    t: seconds since the epoch.
    returns: `2026-12-18 16:00`.
    """
    return datetime_fromtimestamp(t).isoformat(sep = " ", timespec = "minutes")

def action_what(a: Alert, fr: bool) -> str:
    """What to do, without the machine and the vulnerabilities.

    a: the alert.
    fr: French.
    returns: `upgrade nginx to 1.26.3`.
    """
    if a.source == "event" or a.source == "attack":
        return a.reasons[0] if len(a.reasons) > 0 else a.fix
    if a.fix == "reboot":
        return f"redémarrer sur le noyau installé {a.fixed}" if fr else f"reboot into the installed kernel {a.fixed}"
    if a.fix == "upgrade":
        if a.kernel:
            return f"mettre à jour le noyau ({a.component}) vers {a.fixed} et redémarrer" if fr else f"upgrade the kernel ({a.component}) to {a.fixed} and reboot"
        return f"mettre à jour {a.component} vers {a.fixed}" if fr else f"upgrade {a.component} to {a.fixed}"
    return f"{a.component}, pas encore de correctif : appliquer une mitigation" if fr else f"{a.component}, no fix released yet: mitigate"

def action_text(a: Alert, fr: bool) -> str:
    """What to do, with the machine first.

    a: the alert.
    fr: French.
    returns: `app1 : mettre à jour nginx vers 1.26.3`.
    """
    sep = " : " if fr else ": "
    what = action_what(a, fr)
    if a.source == "event" or a.source == "attack":
        return a.host + sep + what
    n = len(a.vulns)
    # the vulnerabilities at MAJOR and above are named, the others counted
    var top: list[str] = [v for v in a.vulns if v.ends_with("(CRITICAL)") or v.ends_with("(MAJOR)")]
    var named = ", ".join(top[:MAX_NAMED])
    if len(top) > MAX_NAMED:
        named += f" +{len(top) - MAX_NAMED}"
    lesser = n - len(top)
    if lesser > 0:
        named += (f" et {lesser} moindre{"s" if lesser > 1 else ""}" if fr else f" and {lesser} lesser")
    var fixes = ""
    if a.fix == "nofix":
        fixes = f" ({n} vulnérabilité{"s" if n > 1 else ""} : {named})" if fr else f" ({n} vulnerabilit{"ies" if n > 1 else "y"}: {named})"
    else:
        fixes = f" (corrige {n} vulnérabilité{"s" if n > 1 else ""} : {named})" if fr else f" (fixes {n} vulnerabilit{"ies" if n > 1 else "y"}: {named})"
    return a.host + sep + what + fixes

# an attack's kind, in words
ATTACK_TITLES: dict[str, (str, str)] = {
    "login_after_failures": ("connexion après des échecs", "login after failures"),
    "login_after_scan": ("connexion après un scan de ports", "login after a port scan"),
    "new_login_address": ("connexion depuis un nouveau réseau", "login from a new network"),
    "root_login": ("connexion root par ssh", "root login over ssh"),
    "account_change": ("changement de compte", "account change"),
    "web_attack": ("attaque web réussie", "web attack that worked"),
    "brute_force": ("force brute", "brute force"),
}

def attack_title(a: Alert, fr: bool) -> str:
    """An attack alert's kind, in words.

    a: the alert (its `fix` holds the kind).
    fr: French.
    returns: `[brute force]`.
    """
    match ATTACK_TITLES.get(a.fix):
        case Some(t):
            f, e = t
            return "[" + (f if fr else e) + "]"
        case None:
            return "[" + a.fix + "]"
    return ""

def how_to_ack(a: Alert, fr: bool) -> str:
    """How to acknowledge an alert: the last line of the messages whose
    acknowledgement does something, a CRITICAL alert (its repeats and
    e-mail stop) and an event to acknowledge.

    a: the alert.
    fr: French.
    returns: the line.
    """
    if fr:
        return f"Acquitter : une réaction, une réponse citant ce message, ou « ack {a.id} »."
    return f"Acknowledge: a reaction, a reply quoting this message, or `ack {a.id}`."

def notice_text(n: Notice, language: str) -> str:
    """A notice's Zulip message. A CRITICAL message and an event to
    acknowledge end with how to acknowledge it; the others (MAJOR and
    MINOR attacks, summaries, the digest, closings) carry no such line.

    n: the notice.
    language: `fr` or `en`.
    returns: the Markdown.
    """
    fr = language == "fr"
    a = n.alert
    reasons = ("Raisons : " if fr else "Reasons: ") + "; ".join(a.reasons)
    tag = f" [{a.id}]"
    if n.kind == "raise" or n.kind == "rise" or n.kind == "repeat":
        var head = "🚨 CRITIQUE" if fr else "🚨 CRITICAL"
        if n.kind == "rise":
            head += " (aggravée)" if fr else " (risen)"
        if n.kind == "repeat":
            head += " (rappel)" if fr else " (reminder)"
        if a.source == "event":
            return f"{head} {action_text(a, fr)}{tag}\n{expired_line(a, fr)}\n{how_to_ack(a, fr)}"
        if a.source == "attack":
            return f"{head} {attack_title(a, fr)} {action_text(a, fr)}{tag}\n{how_to_ack(a, fr)}"
        return f"{head} {action_text(a, fr)}{tag}\n{reasons}\n{how_to_ack(a, fr)}"
    if n.kind == "attack":
        if a.id == "":
            # a summary of attacks not posted one by one
            return (
                ("⚠️ " if a.level == "MAJOR" else ("ℹ️ " if a.level == "INFO" else "🔸 "))
                + "; ".join(a.reasons)
            )
        var head = ("⚠️ MAJEURE" if fr else "⚠️ MAJOR") if a.level == "MAJOR" else ("🔸 MINEURE" if fr else "🔸 MINOR")
        if a.level == "INFO":
            head = "ℹ️ INFO"
        # a MAJOR or MINOR attack closes by itself: no acknowledgement asked
        return f"{head} {attack_title(a, fr)} {action_text(a, fr)}{tag}"
    if n.kind == "close":
        # an event resolved by the change that undoes it says which
        why = f"\n{a.reasons[len(a.reasons) - 1]}" if a.source == "event" and len(a.reasons) > 1 else ""
        return (f"✅ Résolu : {action_text(a, fr)}{tag}{why}" if fr else f"✅ Resolved: {action_text(a, fr)}{tag}{why}")
    if n.kind == "ack_ask":
        who = ", ".join(a.users)
        if fr:
            return f"❓ À ACQUITTER {action_text(a, fr)}{tag}\nRègle {a.rule} ; peuvent acquitter : {who}. Avant {local_time(a.deadline)}, sinon CRITIQUE et e-mail.\n{how_to_ack(a, fr)}"
        return f"❓ ACKNOWLEDGE {action_text(a, fr)}{tag}\nRule {a.rule}; may acknowledge: {who}. Before {local_time(a.deadline)}, else CRITICAL and e-mail.\n{how_to_ack(a, fr)}"
    if n.kind == "expired":
        head = "🚨 CRITIQUE" if fr else "🚨 CRITICAL"
        return f"{head} {action_text(a, fr)}{tag}\n{expired_line(a, fr)}\n{how_to_ack(a, fr)}"
    if n.kind == "digest":
        var lines: list[str] = []
        k = len(n.extra)
        if fr:
            lines.append(
                f"Digest du jour : {k} alerte{"s" if k > 1 else ""} MAJEURE{"S" if k > 1 else ""} nouvelle{"s" if k > 1 else ""} ou modifiée{"s" if k > 1 else ""}",
            )
        else:
            lines.append(f"Daily digest: {k} MAJOR alert{"s" if k > 1 else ""} new or changed")
        for x in n.extra:
            lines.append(f"- {action_text(x, fr)} [{x.id}]")
        if n.rest > 0:
            lines.append(
                f"Et {n.rest} autre{"s" if n.rest > 1 else ""} alerte{"s" if n.rest > 1 else ""} MAJEURE{"S" if n.rest > 1 else ""} ouverte{"s" if n.rest > 1 else ""}, inchangée{"s" if n.rest > 1 else ""}." if fr else f"And {n.rest} other open MAJOR alert{"s" if n.rest > 1 else ""}, unchanged.",
            )
        return "\n".join(lines)
    return action_text(a, fr) + tag

def expired_line(a: Alert, fr: bool) -> str:
    """The line saying an event was not acknowledged in time.

    a: the alert.
    fr: French.
    returns: the line.
    """
    if fr:
        return f"Non acquitté avant {local_time(a.deadline)} (règle {a.rule}, peuvent acquitter : {", ".join(a.users)}). E-mail envoyé."
    return f"Not acknowledged before {local_time(a.deadline)} (rule {a.rule}, may acknowledge: {", ".join(a.users)}). E-mail sent."

def acked_text(a: Alert, who: str, language: str) -> str:
    """The answer to an acknowledgement.

    a: the alert.
    who: who acknowledged.
    language: `fr` or `en`.
    returns: the text.
    """
    if language == "fr":
        return f"[{a.id}] acquitté par {who}."
    return f"[{a.id}] acknowledged by {who}."

def group_ack_text(ids: list[str], language: str) -> str:
    """The message after several alerts to acknowledge posted together
    in a topic.

    ids: their ids.
    language: `fr` or `en`.
    returns: `Acquitter les 10 d'un coup : « ack A34-A43 »`.
    """
    if language == "fr":
        return f"Acquitter les {len(ids)} d'un coup : « ack {id_ranges(ids)} »"
    return f"Acknowledge all {len(ids)} at once: `ack {id_ranges(ids)}`"

def ack_replies(
    results: list[AckResult],
    problems: list[str],
    who: str,
    topic: str,
    language: str,
) -> list[(str, str)]:
    """The answers to one acknowledgement message (or reaction): one
    message per topic, the alerts acknowledged in one line
    (`A34-A43 acquittées par Alice.`), then each refusal with its
    reason, then the ranges not understood.

    results: the outcomes, in order.
    problems: the ranges refused (ack_request).
    who: who acknowledged.
    topic: the topic the message was written in, "" for a reaction
        (each alert's machine then).
    language: `fr` or `en`.
    returns: each topic with its text.
    """
    fr = language == "fr"
    var order: list[str] = []
    var acked: dict[str, list[Alert]] = {}
    var lines: dict[str, list[str]] = {}
    for r in results:
        if r.outcome != "acked" and r.outcome != "refused":
            continue
        t = topic if topic != "" else r.alert.host
        if not (t in lines):
            order.append(t)
            lines[t] = []
            acked[t] = []
        if r.outcome == "acked":
            acked[t].append(r.alert.clone())
        else:
            lines[t].append(refused_text(r.alert, who, language))
    if len(problems) > 0 and topic != "":
        if not (topic in lines):
            order.append(topic)
            lines[topic] = []
            acked[topic] = []
        for p in problems:
            lines[topic].append(("Non compris : " if fr else "Not understood: ") + p + ".")
    var out: list[(str, str)] = []
    for t in order:
        var texts: list[str] = []
        as_ = acked[t].clone()
        if len(as_) == 1:
            texts.append(acked_text(as_[0], who, language))
        elif len(as_) > 1:
            ids = id_ranges([a.id for a in as_])
            texts.append(f"{ids} acquittées par {who}." if fr else f"{ids} acknowledged by {who}.")
        texts.extend(lines[t].clone())
        out.append((t, "\n".join(texts)))
    return out

def refused_text(a: Alert, who: str, language: str) -> str:
    """The answer to someone who may not acknowledge.

    a: the alert.
    who: who tried.
    language: `fr` or `en`.
    returns: the text.
    """
    fr = language == "fr"
    if a.source == "event":
        return f"[{a.id}] {who} ne peut pas acquitter la règle {a.rule}." if fr else f"[{a.id}] {who} may not acknowledge rule {a.rule}."
    return f"[{a.id}] {who} ne peut pas acquitter cette alerte." if fr else f"[{a.id}] {who} may not acknowledge this alert."

def mail_subject(a: Alert, language: str) -> str:
    """An escalation e-mail's subject.

    a: the alert.
    language: `fr` or `en`.
    returns: the subject.
    """
    fr = language == "fr"
    head = "[vigipat] CRITIQUE non acquittée" if fr else "[vigipat] CRITICAL, not acknowledged"
    return f"{head}: {a.host} [{a.id}]"

def mail_body(a: Alert, language: str) -> str:
    """An escalation e-mail's text.

    a: the alert.
    language: `fr` or `en`.
    returns: the text.
    """
    fr = language == "fr"
    var lines: list[str] = []
    lines.append(action_text(a, fr))
    lines.append("")
    if a.source == "event":
        lines.append(
            expired_line(a, fr).replace(" E-mail envoyé.", "").replace(" E-mail sent.", ""),
        )
    else:
        lines.append(("Raisons : " if fr else "Reasons: ") + "; ".join(a.reasons))
        lines.append(
            (f"CRITIQUE depuis {local_time(a.critical_since)}, sans acquittement sur Zulip." if fr else f"CRITICAL since {local_time(a.critical_since)}, not acknowledged on Zulip."),
        )
    lines.append("")
    lines.append(
        (f"Acquitter sur Zulip : une réaction au message, ou « ack {a.id} »." if fr else f"Acknowledge on Zulip: a reaction to the message, or `ack {a.id}`."),
    )
    return "\n".join(lines) + "\n"
