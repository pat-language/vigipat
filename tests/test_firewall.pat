"""Tests of the firewall summaries: nftables JSON (Debian 12) and
iptables-save with ufw (Ubuntu 24.04), the agent's own bans left out."""

from vigipat.probe.firewall import parse_nft_json, parse_iptables_save

def data(name: str) -> str:
    """A sample file of tests/data.

    name: its path under tests/data.
    returns: its text.
    """
    return read_file("tests/data/" + name).unwrap()

def test_nft() throws ValueError:
    """Chains with hooks and policies, rule counts, and the port accepts
    with their source and interface limits.

    throws ValueError: the sample is not JSON.
    """
    rs = parse_nft_json(data("debian12/nft-ruleset.json"))
    assert rs.tables == ["inet filter"]
    assert len(rs.chains) == 4
    assert (
        rs.chains[0].name == "input"
        and rs.chains[0].hook == "input"
        and rs.chains[0].policy == "drop"
    )
    assert rs.chains[0].rules == 7, f"{rs.chains[0].rules}"
    assert rs.chains[3].name == "vpn_only" and rs.chains[3].hook == "" and rs.chains[3].rules == 1
    assert rs.total_rules() == 8
    assert len(rs.accepts) == 4
    assert (
        rs.accepts[0].proto == "tcp"
        and rs.accepts[0].ports == "22"
        and rs.accepts[0].source == ""
    )
    assert rs.accepts[1].ports == "80,443" and rs.accepts[1].source == "10.200.0.0/24"
    assert rs.accepts[2].proto == "udp" and rs.accepts[2].ports == "51820"
    assert rs.accepts[3].chain == "vpn_only" and rs.accepts[3].ports == "9100-9110"

def test_iptables_ufw():
    """ufw's chains: built-in ones with their policy, user chains without;
    ACCEPT rules with ports, a DROP left out."""
    rs = parse_iptables_save(data("ubuntu2404/iptables-save.txt"), "ip")
    assert rs.tables == ["ip filter", "ip nat"]
    assert (
        rs.chains[0].name == "INPUT"
        and rs.chains[0].hook == "input"
        and rs.chains[0].policy == "drop"
        and rs.chains[0].rules == 2
    )
    assert (
        rs.chains[3].name == "ufw-before-input"
        and rs.chains[3].hook == ""
        and rs.chains[3].rules == 2
    )
    assert len(rs.accepts) == 3
    assert rs.accepts[0].chain == "ufw-user-input" and rs.accepts[0].ports == "22"
    assert rs.accepts[1].ports == "80,443" and rs.accepts[1].source == "10.200.0.0/24"
    assert rs.accepts[2].ports == "6000-6010"
    assert rs.total_rules() == 9

def test_nft_own_bans() throws ValueError:
    """The agent's table `inet vigipat` and an iptables-nft chain
    VIGIPAT with its jump are left out; a raw table with Docker's rule
    stays, one that held only the agent's chain goes.

    throws ValueError: never.
    """
    text = "{\"nftables\": [{\"metainfo\": {\"version\": \"1.0.9\"}}, {\"table\": {\"family\": \"inet\", \"name\": \"filter\"}}, {\"chain\": {\"family\": \"inet\", \"table\": \"filter\", \"name\": \"input\", \"type\": \"filter\", \"hook\": \"input\", \"prio\": 0, \"policy\": \"drop\"}}, {\"rule\": {\"family\": \"inet\", \"table\": \"filter\", \"chain\": \"input\", \"expr\": [{\"match\": {\"op\": \"==\", \"left\": {\"payload\": {\"protocol\": \"tcp\", \"field\": \"dport\"}}, \"right\": 22}}, {\"accept\": null}]}}, {\"table\": {\"family\": \"inet\", \"name\": \"vigipat\"}}, {\"set\": {\"family\": \"inet\", \"name\": \"ban4\", \"table\": \"vigipat\", \"type\": \"ipv4_addr\", \"flags\": [\"timeout\"], \"elem\": [\"203.0.113.1\"]}}, {\"chain\": {\"family\": \"inet\", \"table\": \"vigipat\", \"name\": \"prerouting\", \"type\": \"filter\", \"hook\": \"prerouting\", \"prio\": -150, \"policy\": \"accept\"}}, {\"rule\": {\"family\": \"inet\", \"table\": \"vigipat\", \"chain\": \"prerouting\", \"expr\": [{\"drop\": null}]}}, {\"rule\": {\"family\": \"inet\", \"table\": \"vigipat\", \"chain\": \"prerouting\", \"expr\": [{\"drop\": null}]}}, {\"table\": {\"family\": \"ip\", \"name\": \"raw\"}}, {\"chain\": {\"family\": \"ip\", \"table\": \"raw\", \"name\": \"PREROUTING\", \"type\": \"filter\", \"hook\": \"prerouting\", \"prio\": -300, \"policy\": \"accept\"}}, {\"chain\": {\"family\": \"ip\", \"table\": \"raw\", \"name\": \"VIGIPAT\"}}, {\"rule\": {\"family\": \"ip\", \"table\": \"raw\", \"chain\": \"PREROUTING\", \"expr\": [{\"counter\": {\"packets\": 0, \"bytes\": 0}}, {\"jump\": {\"target\": \"VIGIPAT\"}}]}}, {\"rule\": {\"family\": \"ip\", \"table\": \"raw\", \"chain\": \"VIGIPAT\", \"expr\": [{\"drop\": null}]}}, {\"table\": {\"family\": \"ip6\", \"name\": \"raw\"}}, {\"chain\": {\"family\": \"ip6\", \"table\": \"raw\", \"name\": \"PREROUTING\", \"type\": \"filter\", \"hook\": \"prerouting\", \"prio\": -300, \"policy\": \"accept\"}}, {\"chain\": {\"family\": \"ip6\", \"table\": \"raw\", \"name\": \"VIGIPAT\"}}, {\"rule\": {\"family\": \"ip6\", \"table\": \"raw\", \"chain\": \"PREROUTING\", \"expr\": [{\"jump\": {\"target\": \"VIGIPAT\"}}]}}, {\"rule\": {\"family\": \"ip6\", \"table\": \"raw\", \"chain\": \"PREROUTING\", \"expr\": [{\"match\": {\"op\": \"==\", \"left\": {\"payload\": {\"protocol\": \"ip6\", \"field\": \"daddr\"}}, \"right\": \"fd00::2\"}}, {\"drop\": null}]}}]}"
    rs = parse_nft_json(text)
    assert rs.tables == ["inet filter", "ip6 raw"], f"{rs.tables}"
    assert len(rs.chains) == 2
    assert rs.chains[0].name == "input" and rs.chains[0].rules == 1
    assert (
        rs.chains[1].family == "ip6"
        and rs.chains[1].name == "PREROUTING"
        and rs.chains[1].rules == 1
    )
    assert rs.total_rules() == 2 and len(rs.accepts) == 1

def test_iptables_own_bans():
    """iptables-save's raw table: the chain VIGIPAT, its rules (one per
    address, or the ipset set's) and the jump left out; the raw table gone when nothing else is in it, kept
    with Docker's rule."""
    base = "*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n"
    raw = "*raw\n:PREROUTING ACCEPT [120:7200]\n:OUTPUT ACCEPT [80:4800]\n:VIGIPAT - [0:0]\n-A PREROUTING -j VIGIPAT\n-A VIGIPAT -s 203.0.113.1/32 -j DROP\n-A VIGIPAT -s 203.0.113.2/32 -j DROP\nCOMMIT\n"
    plain = parse_iptables_save(base, "ip")
    with_bans = parse_iptables_save(base + raw, "ip")
    assert with_bans.tables == ["ip filter"] and plain.tables == with_bans.tables
    assert len(with_bans.chains) == 1 and with_bans.total_rules() == plain.total_rules()
    # the bans through ipset: the chain's one rule matching the set
    ipset = "*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:VIGIPAT - [0:0]\n-A PREROUTING -j VIGIPAT\n-A VIGIPAT -m set --match-set vigipat4 src -j DROP\nCOMMIT\n"
    with_set = parse_iptables_save(base + ipset, "ip")
    assert with_set.tables == plain.tables and with_set.total_rules() == plain.total_rules()
    docker = "*raw\n:PREROUTING ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\n:VIGIPAT - [0:0]\n-A PREROUTING -j VIGIPAT\n-A PREROUTING -d 172.17.0.2/32 ! -i docker0 -j DROP\n-A VIGIPAT -s 2001:db8::1/128 -j DROP\nCOMMIT\n"
    rs = parse_iptables_save(base + docker, "ip6")
    assert rs.tables == ["ip6 filter", "ip6 raw"]
    assert len(rs.chains) == 3 and rs.chains[1].name == "PREROUTING" and rs.chains[1].rules == 1
    assert rs.total_rules() == 2
