from conftest import base_files, enable, install, run
from gspp_hostcheck.checks.firewall import parse_nft
from gspp_hostcheck.model import Status

NFT_DROP = """
table inet filter {
	chain input {
		type filter hook input priority filter; policy drop;
		ct state established,related accept
		iif "lo" accept
		tcp dport { 22, 443 } accept
	}
	chain forward {
		type filter hook forward priority filter; policy drop;
	}
	chain output {
		type filter hook output priority filter; policy accept;
	}
	chain helper {
		counter packets 3 bytes 180 drop
	}
}
"""

NFT_FIREWALLD = """
table inet firewalld {
	chain filter_INPUT {
		type filter hook input priority filter + 10; policy accept;
		ct state { established, related } accept
		jump filter_INPUT_ZONES
		reject with icmpx admin-prohibited
	}
	chain filter_OUTPUT {
		type filter hook output priority filter + 10; policy accept;
		oifname "lo" accept
	}
}
"""

NFT_V4_ONLY = """
table ip filter {
	chain INPUT {
		type filter hook input priority 0; policy accept;
		tcp dport 22 accept
		counter packets 10 bytes 600 log prefix "drop: " drop comment "Rest verwerfen"
	}
}
"""


def test_parse_nft_base_chains_only():
    chains = parse_nft(NFT_DROP)
    assert [(c.family, c.table, c.name, c.hook, c.policy) for c in chains] == [
        ("inet", "filter", "input", "input", "drop"),
        ("inet", "filter", "forward", "forward", "drop"),
        ("inet", "filter", "output", "output", "accept"),
    ]
    assert chains[0].default_deny and not chains[2].default_deny
    assert len(chains[0].rules) == 3


def test_parse_nft_final_reject_counts_as_default_deny():
    chains = {c.name: c for c in parse_nft(NFT_FIREWALLD)}
    assert chains["filter_INPUT"].default_deny
    assert not chains["filter_OUTPUT"].default_deny
    assert parse_nft(NFT_V4_ONLY)[0].default_deny


def test_parse_nft_single_line_chain_and_empty_input():
    chains = parse_nft("table ip6 f { chain in { type filter hook input priority 0; policy drop; } }")
    assert chains and chains[0].family == "ip6" and chains[0].policy == "drop"
    assert parse_nft("") == []


MODULES = {
    "/sys/module/nf_tables/refcnt": "1\n",
    "/proc/net/ip_tables_names": "filter\n",
    "/proc/net/ip6_tables_names": "filter\n",
}


def loaded(**extra):
    """System, auf dem die Paketfilter-Module bereits geladen sind."""
    return base_files(**MODULES, **extra)


def live(nft="", iptables=None, ip6tables=None):
    commands = {"nft list ruleset": nft}
    if iptables is not None:
        commands["iptables -S"] = iptables
    if ip6tables is not None:
        commands["ip6tables -S"] = ip6tables
    return commands


def test_runtime_nft_default_deny():
    assert run("firewall-eingehend", loaded(), commands=live(NFT_DROP)).status is Status.PASS
    assert run("firewall-ausgehend", loaded(), commands=live(NFT_DROP)).status is Status.FAIL


def test_runtime_no_rules_fails():
    assert run("firewall-eingehend", loaded(), commands=live("")).status is Status.FAIL


def test_no_query_when_kernel_modules_are_not_loaded():
    """Die Abfrage würde nf_tables bzw. iptable_filter nachladen und das System verändern."""
    from gspp_hostcheck.checks.firewall import inspect_firewall
    from gspp_hostcheck.system import FakeSystem

    system = FakeSystem(files=base_files(**{"/proc/modules": "ext4 1 0 - Live 0x0\n"}), commands=live(NFT_DROP, "-P INPUT DROP\n", "-P INPUT DROP\n"))
    view = inspect_firewall(system)
    assert not any(call.startswith(("nft", "iptables", "ip6tables")) for call in system.calls)
    assert view.looked_at_runtime and view.inbound.restricted is False
    assert any("nf_tables ist nicht geladen" in line for line in view.evidence)


def test_ipv6_must_be_covered():
    result = run("firewall-eingehend", loaded(), commands=live(NFT_V4_ONLY))
    assert result.status is Status.FAIL
    assert any("IPv6" in line for line in result.evidence)
    no_v6 = loaded(**{"/proc/sys/net/ipv6/conf/all/disable_ipv6": "1\n"})
    assert run("firewall-eingehend", no_v6, commands=live(NFT_V4_ONLY)).status is Status.PASS


def test_runtime_iptables_policies():
    drop = "-P INPUT DROP\n-P FORWARD DROP\n-P OUTPUT ACCEPT\n-A INPUT -i lo -j ACCEPT\n"
    accept = "-P INPUT ACCEPT\n-P FORWARD ACCEPT\n-P OUTPUT ACCEPT\n"
    assert run("firewall-eingehend", loaded(), commands=live("", drop, drop)).status is Status.PASS
    assert run("firewall-eingehend", loaded(), commands=live("", drop, accept)).status is Status.FAIL
    assert run("firewall-eingehend", loaded(), commands=live("", accept, accept)).status is Status.FAIL


def test_without_root_and_without_config_is_unknown():
    assert run("firewall-eingehend", loaded(), commands=live(NFT_DROP), root=False).status is Status.UNKNOWN


UFW_ON = {"/etc/ufw/ufw.conf": "ENABLED=yes\nLOGLEVEL=low\n", "/etc/default/ufw": 'IPV6=yes\nDEFAULT_INPUT_POLICY="DROP"\nDEFAULT_OUTPUT_POLICY="ACCEPT"\n'}


def test_ufw_config_without_root():
    files = base_files(**UFW_ON)
    result = run("firewall-eingehend", files, root=False)
    assert result.status is Status.PASS
    assert any("nicht gelesen" in line for line in result.evidence)
    assert run("firewall-ausgehend", files, root=False).status is Status.FAIL
    off = base_files(**{"/etc/ufw/ufw.conf": "ENABLED=no\n"})
    assert run("firewall-eingehend", off, root=False).status is Status.UNKNOWN


def test_ufw_without_ipv6_filter():
    files = base_files(**{"/etc/ufw/ufw.conf": "ENABLED=yes\n", "/etc/default/ufw": 'IPV6=no\nDEFAULT_INPUT_POLICY="DROP"\n'})
    assert run("firewall-eingehend", files, root=False).status is Status.FAIL


def test_config_says_deny_but_runtime_does_not_is_unknown():
    result = run("firewall-eingehend", loaded(**UFW_ON), commands=live(""))
    assert result.status is Status.UNKNOWN
    assert any("Widerspruch" in line for line in result.evidence)


def test_firewalld_zone():
    files = enable(base_files(**{"/etc/firewalld/firewalld.conf": "DefaultZone=public\n"}), "firewalld.service")
    assert run("firewall-eingehend", files, root=False).status is Status.PASS
    assert run("firewall-ausgehend", files, root=False).status is Status.FAIL


def test_firewalld_trusted_zone_overrides_chain_structure():
    files = enable(loaded(**{"/etc/firewalld/firewalld.conf": "DefaultZone=trusted\n"}), "firewalld.service")
    assert run("firewall-eingehend", files, commands=live(NFT_FIREWALLD)).status is Status.FAIL
    custom = enable(
        base_files(**{"/etc/firewalld/firewalld.conf": "DefaultZone=intern\n", "/etc/firewalld/zones/intern.xml": '<zone target="ACCEPT"></zone>'}),
        "firewalld.service",
    )
    assert run("firewall-eingehend", custom, root=False).status is Status.FAIL


def test_firewalld_installed_but_disabled():
    files = install(loaded(**{"/etc/firewalld/firewalld.conf": "DefaultZone=public\n"}), "firewalld.service")
    assert run("firewall-eingehend", files, root=False).status is Status.UNKNOWN  # live, ohne Root, nichts aktiv
    assert run("firewall-eingehend", files, commands=live("")).status is Status.FAIL


def test_nftables_conf_with_include():
    files = enable(
        base_files(**{"/etc/nftables.conf": 'flush ruleset\ninclude "/etc/nftables.d/*.nft"\n', "/etc/nftables.d/filter.nft": NFT_DROP}),
        "nftables.service",
    )
    assert run("firewall-eingehend", files, root=False).status is Status.PASS
    disabled = install(loaded(**{"/etc/nftables.conf": NFT_DROP}), "nftables.service")
    assert run("firewall-eingehend", disabled, commands=live("")).status is Status.FAIL


def test_persistent_iptables():
    rules = "*filter\n:INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n"
    files = enable(base_files(**{"/etc/iptables/rules.v4": rules, "/etc/iptables/rules.v6": rules}), "netfilter-persistent.service")
    assert run("firewall-eingehend", files, root=False).status is Status.PASS
    v4_only = enable(base_files(**{"/etc/iptables/rules.v4": rules}), "netfilter-persistent.service")
    assert run("firewall-eingehend", v4_only, root=False).status is Status.FAIL


def test_container_is_not_applicable():
    files = base_files(**{"/run/.containerenv": ""})
    assert run("firewall-eingehend", files).status is Status.NA
    assert run("firewall-ausgehend", files).status is Status.NA


def test_system_container_without_own_filter_is_unknown_not_failed():
    lxc = loaded(**{"/run/systemd/container": "lxc\n"})
    result = run("firewall-eingehend", lxc, commands=live(""))
    assert result.status is Status.UNKNOWN and "Hostsystem" in result.summary
    assert run("firewall-eingehend", lxc, commands=live(NFT_DROP)).status is Status.PASS
