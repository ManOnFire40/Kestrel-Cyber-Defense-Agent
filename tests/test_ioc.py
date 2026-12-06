import pytest

from kestrel.ioc import IocError, extract, is_internal, parse, refang
from kestrel.models import Observable, ObsType


@pytest.mark.parametrize("raw,typ,val", [
    ("hxxps://evil[.]com/path?a=1", ObsType.URL, "https://evil.com/path?a=1"),
    ("EVIL[.]Example(.)COM", ObsType.DOMAIN, "evil.example.com"),
    ("91.92.93[.]94", ObsType.IPV4, "91.92.93.94"),
    ("2001:DB8::1", ObsType.IPV6, "2001:db8::1"),
    ("d41d8cd98f00b204e9800998ecf8427e", ObsType.MD5, "d41d8cd98f00b204e9800998ecf8427e"),
    ("DA39A3EE5E6B4B0D3255BFEF95601890AFD80709", ObsType.SHA1, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
    ("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", ObsType.SHA256,
     "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"),
    ("bad[@]phish[.]net", ObsType.EMAIL, "bad@phish.net"),
])
def test_parse(raw, typ, val):
    o = parse(raw)
    assert (o.type, o.value) == (typ, val)


@pytest.mark.parametrize("bad", ["", "not an ioc", "evil", "12345"])
def test_parse_rejects(bad):
    with pytest.raises(IocError):
        parse(bad)


def test_refang_leaves_normal_text():
    assert refang("plain text.") == "plain text."


def test_extract_from_report():
    text = """Actor used hxxp://update-check[.]info/a.php and mailed from hr[@]corp-payroll[.]com.
    C2 at 198.51.100.7, dropper evil.exe (sha256 e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855).
    Also seen: badsite.org."""
    got = {str(o) for o in extract(text)}
    assert "url:http://update-check.info/a.php" in got
    assert "email:hr@corp-payroll.com" in got
    assert "ipv4:198.51.100.7" in got
    assert "sha256:e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855" in got
    assert "domain:badsite.org" in got
    # not reported: filename, nor the domains already inside the URL/email
    assert "domain:evil.exe" not in got
    assert "domain:update-check.info" not in got
    assert "domain:corp-payroll.com" not in got


def test_is_internal():
    assert is_internal(parse("10.1.2.3"))
    assert is_internal(parse("192.168.0.5"))
    assert not is_internal(parse("8.8.8.8"))
    assert is_internal(parse("dc01.corp.local"), ["corp.local"])
    assert is_internal(parse("https://intranet.corp.local/x"), ["corp.local"])
    assert is_internal(parse("http://10.0.0.1/x"))
    assert is_internal(parse("user@corp.local"), ["corp.local"])
    assert not is_internal(parse("evilcorp.local.com"), ["corp.local"])


def test_observable_is_hashable():
    assert len({Observable(type=ObsType.IPV4, value="1.1.1.1"), parse("1.1.1.1")}) == 1
