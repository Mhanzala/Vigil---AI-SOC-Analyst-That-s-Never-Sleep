from enrichment.iocs import extract_iocs


def types(iocs):
    return {(i.type, i.value) for i in iocs}


def test_extracts_and_refangs():
    got = types(extract_iocs(
        "Beacon to hxxp://evil-update[.]xyz/payload from 185.220.101.4",
        raw={"proc": {"sha256": "a" * 64, "parent": "powershell.exe"}},
    ))
    assert ("url", "http://evil-update.xyz/payload") in got
    assert ("ip", "185.220.101.4") in got
    assert ("sha256", "a" * 64) in got
    assert not any(v == "powershell.exe" for _, v in got)


def test_skips_private_ips_and_allowlisted_domains():
    got = types(extract_iocs("10.0.0.5 talked to 192.168.1.1 and update.microsoft.com"))
    assert got == set()


def test_hash_lengths_do_not_overlap():
    got = types(extract_iocs("b" * 64))
    assert got == {("sha256", "b" * 64)}
