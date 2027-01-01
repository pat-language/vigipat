"""The Microsoft 365 connector: the records that make events and those
that do not, the listings' windows, the API's times, the cursor, and
the `[m365]` section."""

from std.json import Json, json_loads
from vigipat.m365 import (
    M365Cursor,
    record_event,
    forwarding,
    windows,
    api_time,
    api_seconds,
    load_cursor,
    save_cursor,
    load_m365,
    WINDOW,
    RETENTION,
)
from vigipat.config import parse_config
from vigipat.events import SecEvent
from fakes import temp_dir, drop

ADMINS = ["root-admin@example.org"]

def ev(rec: str) -> Option[SecEvent] throws ValueError:
    """The event a record makes.

    rec: the record, JSON.
    returns: the event, None for none.
    throws ValueError: a record or a configuration the test writes is not valid.
    """
    return record_event(json_loads(rec), "microsoft365", ADMINS)

def kind_of(rec: str) -> str throws ValueError:
    """The kind of event a record makes.

    rec: the record, JSON.
    returns: the kind, "" for none.
    throws ValueError: a record or a configuration the test writes is not valid.
    """
    match ev(rec):
        case Some(e):
            return e.kind
        case None:
            return ""

def test_admin_signins() throws ValueError:
    """An administrator's sign-in and failed sign-in are events, in
    words with the address and the device; another user's are not.

    throws ValueError: a record or a configuration the test writes is not valid.
    """
    rec = "{\"CreationTime\": \"2026-12-08T04:28:01\", \"Operation\": \"UserLoggedIn\", \"RecordType\": 15,\n        \"UserId\": \"Root-Admin@example.org\", \"ClientIP\": \"192.0.2.7\",\n        \"DeviceProperties\": [{\"Name\": \"OS\", \"Value\": \"Windows10\"}, {\"Name\": \"BrowserType\", \"Value\": \"Chrome\"}]}"
    match ev(rec):
        case Some(e):
            assert e.source == "m365"
            assert e.kind == "m365_admin_signin"
            assert e.host == "microsoft365"
            assert e.subject == "Root-Admin@example.org"
            assert (
                e.detail
                == "Root-Admin@example.org signed in to Microsoft 365 from 192.0.2.7 (Windows10, Chrome) at 2026-12-08 04:28 UTC"
            )
            assert e.at == "2026-12-08T04:28:01Z"
        case None:
            assert false
    failed = "{\"CreationTime\": \"2026-12-07T11:42:33\", \"Operation\": \"UserLoginFailed\",\n        \"UserId\": \"root-admin@example.org\", \"ClientIP\": \"198.51.100.1\", \"LogonError\": \"InvalidUserNameOrPassword\"}"
    match ev(failed):
        case Some(e):
            assert e.kind == "m365_admin_failed"
            assert e.detail.contains(
                "failed to sign in to Microsoft 365 from 198.51.100.1: InvalidUserNameOrPassword",
            )
        case None:
            assert false
    assert kind_of("{\"Operation\": \"UserLoggedIn\", \"UserId\": \"alice@example.org\"}") == ""
    assert kind_of("{\"Operation\": \"UserLoginFailed\", \"UserId\": \"alice@example.org\"}") == ""

def test_directory_changes() throws ValueError:
    """Role, application, MFA, account and domain changes are events.

    throws ValueError: a record or a configuration the test writes is not valid.
    """
    role = "{\"CreationTime\": \"2026-12-01T09:00:00\", \"Operation\": \"Add member to role.\", \"UserId\": \"root-admin@example.org\",\n        \"ObjectId\": \"bob@example.org\",\n        \"ModifiedProperties\": [{\"Name\": \"Role.DisplayName\", \"NewValue\": \"\\\"Global Administrator\\\"\", \"OldValue\": \"\"}]}"
    match ev(role):
        case Some(e):
            assert e.kind == "m365_role_added"
            assert e.subject == "bob@example.org Global Administrator"
            assert (
                e.detail
                == "root-admin@example.org made bob@example.org Global Administrator at 2026-12-01 09:00 UTC"
            )
        case None:
            assert false
    consent = "{\"CreationTime\": \"2026-11-30T09:41:24\", \"Operation\": \"Consent to application.\", \"UserId\": \"root-admin@example.org\",\n        \"ObjectId\": \"6e83816e\", \"Target\": [{\"ID\": \"ServicePrincipal_642c\", \"Type\": 2}, {\"ID\": \"Mail Reader\", \"Type\": 1}]}"
    match ev(consent):
        case Some(e):
            assert e.kind == "m365_app_consent"
            assert e.subject == "root-admin@example.org Mail Reader"
            assert (
                e.detail
                == "root-admin@example.org: consent to application Mail Reader at 2026-11-30 09:41 UTC"
            )
        case None:
            assert false
    assert (
        kind_of("{\"Operation\": \"Add service principal credentials.\", \"UserId\": \"x\", \"ObjectId\": \"app\"}")
        == "m365_app_credentials"
    )
    assert (
        kind_of("{\"Operation\": \"Disable Strong Authentication.\", \"UserId\": \"x\", \"ObjectId\": \"bob@example.org\"}")
        == "m365_mfa_disabled"
    )
    assert (
        kind_of("{\"Operation\": \"Add user.\", \"UserId\": \"x\", \"ObjectId\": \"new@example.org\"}")
        == "m365_user_added"
    )
    assert (
        kind_of("{\"Operation\": \"Set domain authentication.\", \"UserId\": \"x\", \"ObjectId\": \"example.org\"}")
        == "m365_domain"
    )
    assert (
        kind_of("{\"Operation\": \"Update user.\", \"UserId\": \"x\", \"ObjectId\": \"bob@example.org\"}")
        == ""
    )

def test_mail_forwarding() throws ValueError:
    """An inbox rule or a mailbox that sends mail on is an event; one that
    stops forwarding, or does something else, is not.

    throws ValueError: a record or a configuration the test writes is not valid.
    """
    rule = "{\"CreationTime\": \"2026-12-02T10:00:00\", \"Operation\": \"New-InboxRule\", \"UserId\": \"bob@example.org\",\n        \"ObjectId\": \"bob@example.org\\\\fwd\",\n        \"Parameters\": [{\"Name\": \"Name\", \"Value\": \"fwd\"}, {\"Name\": \"ForwardTo\", \"Value\": \"evil@example.net\"}]}"
    match ev(rule):
        case Some(e):
            assert e.kind == "m365_mail_forward"
            assert e.detail.contains("sends mail on to evil@example.net")
        case None:
            assert false
    box = json_loads(
        "{\"Operation\": \"Set-Mailbox\", \"Parameters\": [{\"Name\": \"ForwardingSmtpAddress\", \"Value\": \"smtp:x@example.net\"}]}",
    )
    assert forwarding(box) == "smtp:x@example.net"
    assert (
        kind_of("{\"Operation\": \"Set-Mailbox\", \"UserId\": \"NT SERVICE\\\\Exchange\", \"Parameters\": [{\"Name\": \"Arbitration\", \"Value\": \"True\"}]}")
        == ""
    )
    assert (
        kind_of("{\"Operation\": \"Set-Mailbox\", \"UserId\": \"a\", \"Parameters\": [{\"Name\": \"ForwardingSmtpAddress\", \"Value\": \"$null\"}]}")
        == ""
    )
    assert (
        kind_of("{\"Operation\": \"Set-InboxRule\", \"UserId\": \"a\", \"Parameters\": [{\"Name\": \"MoveToFolder\", \"Value\": \"Archive\"}]}")
        == ""
    )

def test_mailbox_access() throws ValueError:
    """A person giving rights on a mailbox is an event; Exchange's own
    service accounts are passed over.

    throws ValueError: a record or a configuration the test writes is not valid.
    """
    rec = "{\"CreationTime\": \"2026-12-18T15:39:26\", \"Operation\": \"Add-MailboxPermission\", \"UserId\": \"root-admin@example.org\",\n        \"ObjectId\": \"ceo@example.org\",\n        \"Parameters\": [{\"Name\": \"User\", \"Value\": \"bob@example.org\"}, {\"Name\": \"AccessRights\", \"Value\": \"FullAccess\"}]}"
    match ev(rec):
        case Some(e):
            assert e.kind == "m365_mailbox_access"
            assert (
                e.detail
                == "root-admin@example.org gave bob@example.org FullAccess on the mailbox ceo@example.org at 2026-12-18 15:39 UTC"
            )
        case None:
            assert false
    service = "{\"Operation\": \"Add-MailboxPermission\", \"UserId\": \"NT SERVICE\\\\MSExchangeAdminApiNetCore (Microsoft.Exchange.AdminApi.NetCore)\",\n        \"ObjectId\": \"DiscoverySearchMailbox\", \"Parameters\": [{\"Name\": \"User\", \"Value\": \"Discovery Management\"}]}"
    assert kind_of(service) == ""

def test_security_alerts() throws ValueError:
    """Microsoft's alerts at Medium or High are events, each its own;
    Low ones and the per-entity records are not.

    throws ValueError: a record or a configuration the test writes is not valid.
    """
    high = "{\"CreationTime\": \"2026-12-05T10:11:30\", \"Operation\": \"AlertTriggered\", \"Severity\": \"High\",\n        \"Name\": \"Suspicious email sending patterns detected\", \"AlertId\": \"a1\"}"
    match ev(high):
        case Some(e):
            assert e.kind == "m365_security_alert"
            assert e.subject == "Suspicious email sending patterns detected a1"
            assert (
                e.detail
                == "Microsoft alert (High): Suspicious email sending patterns detected at 2026-12-05 10:11 UTC"
            )
        case None:
            assert false
    assert (
        kind_of("{\"Operation\": \"AlertTriggered\", \"Severity\": \"Low\", \"Name\": \"Email reported by user as not junk\"}")
        == ""
    )
    assert (
        kind_of("{\"Operation\": \"AlertEntityGenerated\", \"Severity\": \"High\", \"Name\": \"x\"}")
        == ""
    )
    assert (
        kind_of("{\"Operation\": \"DlpRuleMatch\", \"Id\": \"r1\", \"UserId\": \"bob@example.org\",\n        \"PolicyDetails\": [{\"PolicyName\": \"Card numbers\"}]}")
        == "m365_dlp"
    )
    assert kind_of("{\"Operation\": \"MailItemsAccessed\", \"UserId\": \"bob@example.org\"}") == ""

def test_windows_and_times():
    """Listings of 24 hours at most, within the last 7 days; the API's
    times, UTC, with or without a fraction and a Z."""
    now = 1797000000.0
    assert windows(now, now) == []
    assert windows(now - 600.0, now) == [(now - 600.0, now)]
    ws = windows(now - 2.5 * WINDOW, now)
    assert len(ws) == 3
    assert ws[0] == (now - 2.5 * WINDOW, now - 1.5 * WINDOW)
    assert ws[2] == (now - 0.5 * WINDOW, now)
    old = windows(now - 30.0 * 86400.0, now)
    assert old[0][0] == now - RETENTION
    assert old[len(old) - 1][1] == now
    assert api_time(1797000000.0) == "2026-12-11T14:40:00"
    assert api_seconds("2026-12-11T14:40:00") == 1797000000.0
    assert api_seconds("2026-12-11T14:40:00.1234567Z") == 1797000000.0
    assert api_seconds("soon") == 0.0

def test_cursor_and_config() throws IoError, ValueError:
    """The cursor survives a save and a load, forgetting the blobs seen
    long ago; `[m365]` turns the connector on, with lower-case admins;
    the env file needs its three values.

    throws IoError: a file in the test directory failed.
    throws ValueError: a record or a configuration the test writes is not valid.
    """
    d = temp_dir("cursor")
    now = 1797000000.0
    var c = M365Cursor()
    c.until["Audit.Exchange"] = now - 60.0
    c.seen["new"] = now - 3600.0
    c.seen["old"] = now - 3.0 * 86400.0
    save_cursor(d, c, now)
    back = load_cursor(d)
    assert back.until["Audit.Exchange"] == now - 60.0
    assert back.seen.contains("new")
    assert not back.seen.contains("old")
    assert len(load_cursor(d + "/none").until) == 0
    write_file(d + "/m365.env", "TENANT_ID=t\nCLIENT_ID=c\n")?
    chmod(d + "/m365.env", 0o600)?
    try:
        load_m365(d + "/m365.env")
        assert false
    except IoError as e:
        assert e.message().contains("CLIENT_SECRET")
    write_file(d + "/m365.env", "TENANT_ID=t\nCLIENT_ID=c\nCLIENT_SECRET='s=1'\n")?
    chmod(d + "/m365.env", 0o600)?
    assert load_m365(d + "/m365.env").secret == "s=1"
    # mode 440 is accepted: systemd's LoadCredential delivers it so
    chmod(d + "/m365.env", 0o440)?
    assert load_m365(d + "/m365.env").secret == "s=1"
    # readable by others is refused: it holds credentials
    chmod(d + "/m365.env", 0o644)?
    try:
        load_m365(d + "/m365.env")
        assert false
    except IoError as e:
        assert e.message().contains("chmod 600")
    # group write is refused too
    chmod(d + "/m365.env", 0o660)?
    try:
        load_m365(d + "/m365.env")
        assert false
    except IoError as e:
        assert e.message().contains("chmod 600")
    drop(d)
    off = parse_config("listen = \"127.0.0.1:8740\"\n", "t.toml")
    assert off.m365.env == ""
    on = parse_config(
        "[m365]\nadmins = [\"Root-Admin@Example.org\"]\npoll_minutes = 10\n",
        "t.toml",
    )
    assert on.m365.env == "/etc/vigipat/m365.env"
    assert on.m365.admins == ["root-admin@example.org"]
    assert on.m365.poll_minutes == 10.0
    assert on.m365.name == "microsoft365"
    assert "Audit.AzureActiveDirectory" in on.m365.content_types
    try:
        parse_config("[m365]\npoll_minutes = 0.5\n", "t.toml")
        assert false
    except ValueError as e:
        assert e.message().contains("poll_minutes")
