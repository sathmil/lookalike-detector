"""Tests for the DNS check. A fake DNS (a dict) stands in for the network, so these run offline."""

import importlib.util
from pathlib import Path

from detector.dnscheck import Checker, check_run, is_unregistered
from detector.store import init_db

PARKING = ["162.4.84.242"]   # what the .ph registry answers for every name

FAKE_DNS = {
    ("NS", "google.ph"): ["ns1.google.com."],
    ("NS", "paypal-help.ph"): [],
    ("A", "paypal-help.ph"): PARKING,
    ("A", "probe.ph"): PARKING,
    ("NS", "apply-trust.cards"): [],
    ("A", "apply-trust.cards"): [],
    ("NS", "own-server.com"): [],
    ("A", "own-server.com"): ["203.0.113.7"],
    ("A", "probe.com"): [],
}


class FakeDNS:
    def __init__(self, answers):
        self.answers, self.calls = answers, []

    def __call__(self, rtype, name):
        self.calls.append((rtype, name))
        return self.answers.get((rtype, name))   # missing = None = the lookup failed


def checker(answers=FAKE_DNS):
    return Checker(lookup=FakeDNS(answers), probe_label="probe")


def test_registered_domain_has_ns():
    assert checker().classify("google.ph", "ph")[0] == "registered"


def test_wildcard_answers_like_an_invented_name():
    """The run 2 case: no NS, and the same parking address an invented name gets."""
    status, detail = checker().classify("paypal-help.ph", "ph")
    assert status == "wildcard" and "162.4.84.242" in detail


def test_gone_is_kept_not_dropped():
    """No NS and no address: maybe a phishing site that was taken down. Must not count as unregistered."""
    assert checker().classify("apply-trust.cards", "cards")[0] == "gone"


def test_own_address_without_ns_is_not_enough():
    assert checker().classify("own-server.com", "com")[0] == "no_ns"


def test_failed_lookup_is_unknown_never_wildcard():
    """A timeout is not evidence, so it must never drop a hostname."""
    assert checker({}).classify("paypal-help.ph", "ph")[0] == "unknown"


def test_invented_name_looked_up_once_per_suffix():
    c = checker()
    c.classify("paypal-help.ph", "ph")
    c.classify("paypal-help.ph", "ph")
    assert c.lookup.calls.count(("A", "probe.ph")) == 1


def _db_with(hosts):
    conn = init_db(":memory:")
    for h in hosts:
        conn.execute("INSERT INTO domains (hostname, seen_at, run_id) VALUES (?, 't', 3)", (h,))
        conn.execute("INSERT INTO results (hostname, brand, score, outcome) VALUES (?, 'paypal', 0.9, 'flag')", (h,))
    return conn


def test_check_run_writes_one_row_per_hostname_one_lookup_per_domain():
    conn = _db_with(["paypal-help.ph", "www.paypal-help.ph", "google.ph", "paypal-x.pages.dev"])
    c = checker()
    counts = check_run(conn, 3, c, workers=2)
    assert counts == {"wildcard": 2, "registered": 1, "platform": 1}
    assert c.lookup.calls.count(("NS", "paypal-help.ph")) == 1      # two hosts, one domain
    status = dict(conn.execute("SELECT hostname, status FROM dns"))
    assert status["www.paypal-help.ph"] == "wildcard" and status["paypal-x.pages.dev"] == "platform"


def test_sample_pool_leaves_out_wildcard_names():
    spec = importlib.util.spec_from_file_location(
        "sample", Path(__file__).resolve().parents[1] / "scripts" / "sample.py")
    sample = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(sample)

    conn = _db_with(["paypal-help.ph", "google.ph"])
    check_run(conn, 3, checker(), workers=1)
    assert [h for h, _ in sample.pool(conn, 3, "flag")] == ["google.ph"]



def test_failed_invented_name_lookup_is_unknown_and_not_remembered():
    """Without the invented name there's nothing to compare with, so it isn't evidence either way."""
    answers = dict(FAKE_DNS)
    del answers[("A", "probe.ph")]                  # this lookup fails
    c = checker(answers)
    assert c.classify("paypal-help.ph", "ph")[0] == "unknown"
    answers[("A", "probe.ph")] = PARKING            # DNS recovers: the next check works
    assert c.classify("paypal-help.ph", "ph")[0] == "wildcard"


def ph_dns(failures=0):
    """A fake .ph registry: no NS, and the parking address for every name. Fails `failures` times first."""
    calls = []

    def lookup(rtype, name):
        calls.append(name)
        if len(calls) <= failures:
            return None
        return [] if rtype == "NS" else PARKING
    return lookup


def test_is_unregistered_retries_when_dns_does_not_answer():
    assert is_unregistered("www.paypal-help.ph", ph_dns(failures=2), wait=0)


def test_is_unregistered_keeps_the_flag_if_dns_never_answers():
    assert not is_unregistered("www.paypal-help.ph", ph_dns(failures=99), wait=0)


def test_is_unregistered_skips_hosting_platforms():
    assert not is_unregistered("paypal-login.pages.dev", ph_dns(), wait=0)