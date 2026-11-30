"""
Tests for osint_recon.subdomains.

No test touches the network. Pure functions get canned crt.sh data
directly. The crt.sh fetch is tested against a fake requests.get, and
the stage coordinator is tested with the two network functions
(_fetch_crtsh and _resolve_a) replaced by fakes via pytest's monkeypatch.
"""

from datetime import datetime, timezone

import pytest
import requests

from osint_recon import subdomains
from osint_recon.subdomains import (
    _cert_is_current,
    _in_scope,
    _is_wildcard_match,
    _parse_ct_entries,
    _select_for_resolution,
)


@pytest.fixture(autouse=True)
def no_retry_sleep(monkeypatch):
    """
    Replace the retry pause with a recorder, for every test in this file.
    Without this, each retryable failure would really wait 5 seconds.
    Tests that care can inspect the returned list of sleep durations.
    """
    sleeps = []
    monkeypatch.setattr(subdomains.time, "sleep", sleeps.append)
    return sleeps


# A fixed "now" so current-vs-historical results never depend on the
# date the tests happen to run.
NOW = datetime(2026, 11, 29, tzinfo=timezone.utc)
FUTURE = "2027-06-01T00:00:00"
PAST = "2021-01-01T00:00:00"


def cert(name_value, not_after=FUTURE, common_name=None):
    """Build a minimal crt.sh certificate entry for tests."""
    entry = {"name_value": name_value, "not_after": not_after}
    if common_name is not None:
        entry["common_name"] = common_name
    return entry


# ============================================================================
# _in_scope
# ============================================================================

def test_scope_accepts_subdomain():
    assert _in_scope("dev.example.com", "example.com")


def test_scope_accepts_deep_subdomain():
    assert _in_scope("a.b.dev.example.com", "example.com")


def test_scope_rejects_apex_by_default():
    """The apex is not a subdomain of itself"""
    assert not _in_scope("example.com", "example.com")


def test_scope_accepts_apex_when_allowed():
    """Wildcard certs like *.example.com need the apex allowed"""
    assert _in_scope("example.com", "example.com", allow_apex=True)


@pytest.mark.parametrize("name", [
    "notexample.com",           # suffix match without the dot boundary
    "example.com.evil.net",     # target domain embedded in another domain
    "admin@example.com",        # email address from a certificate subject
    "bad_label.example.com",    # underscore is not valid in a hostname
])
def test_scope_rejects_lookalikes_and_junk(name):
    assert not _in_scope(name, "example.com")


# ============================================================================
# _cert_is_current
# ============================================================================

def test_cert_with_future_expiry_is_current():
    assert _cert_is_current({"not_after": FUTURE}, NOW)


def test_cert_with_past_expiry_is_not_current():
    assert not _cert_is_current({"not_after": PAST}, NOW)


@pytest.mark.parametrize("entry", [{}, {"not_after": ""}, {"not_after": "not-a-date"}])
def test_missing_or_bad_expiry_is_not_current(entry):
    """Only positive evidence marks a certificate current"""
    assert not _cert_is_current(entry, NOW)


def test_timezone_aware_expiry_is_handled():
    assert _cert_is_current({"not_after": "2027-06-01T00:00:00+00:00"}, NOW)


# ============================================================================
# _parse_ct_entries
# ============================================================================

def test_parse_splits_multiple_names_per_certificate():
    names, _ = _parse_ct_entries([cert("www.example.com\napi.example.com")], "example.com", NOW)
    assert set(names) == {"www.example.com", "api.example.com"}


def test_parse_normalizes_case_and_trailing_dot():
    names, _ = _parse_ct_entries([cert("  WWW.Example.COM.  ")], "example.com", NOW)
    assert set(names) == {"www.example.com"}


def test_parse_deduplicates_across_certificates():
    entries = [cert("www.example.com"), cert("www.example.com"), cert("WWW.example.com")]
    names, _ = _parse_ct_entries(entries, "example.com", NOW)
    assert list(names) == ["www.example.com"]


def test_parse_labels_expired_only_names_historical():
    names, _ = _parse_ct_entries([cert("old.example.com", PAST)], "example.com", NOW)
    assert names == {"old.example.com": False}


def test_parse_current_certificate_wins_over_expired():
    """A name on one expired and one current cert is current"""
    entries = [cert("www.example.com", PAST), cert("www.example.com", FUTURE)]
    names, _ = _parse_ct_entries(entries, "example.com", NOW)
    assert names == {"www.example.com": True}


def test_parse_separates_wildcard_certificates():
    names, wildcards = _parse_ct_entries([cert("*.example.com\nwww.example.com")], "example.com", NOW)
    assert wildcards == {"*.example.com"}
    assert "*.example.com" not in names


def test_parse_ignores_out_of_scope_wildcards():
    _, wildcards = _parse_ct_entries([cert("*.other.com")], "example.com", NOW)
    assert wildcards == set()


def test_parse_reads_common_name_field():
    names, _ = _parse_ct_entries([cert("", common_name="cn.example.com")], "example.com", NOW)
    assert set(names) == {"cn.example.com"}


def test_parse_drops_apex_lookalikes_and_emails():
    entry = cert("example.com\nnotexample.com\nexample.com.evil.net\nhost@example.com")
    names, _ = _parse_ct_entries([entry], "example.com", NOW)
    assert names == {}


def test_parse_skips_malformed_entries():
    entries = ["garbage", None, {"no_names": True}, cert("ok.example.com")]
    names, _ = _parse_ct_entries(entries, "example.com", NOW)
    assert set(names) == {"ok.example.com"}


def test_parse_empty_results():
    assert _parse_ct_entries([], "example.com", NOW) == ({}, set())


# ============================================================================
# _select_for_resolution
# ============================================================================

def test_selection_orders_common_then_current_then_historical():
    ct = {"zeta.example.com": True, "old.example.com": False, "alpha.example.com": True}
    to_resolve, skipped = _select_for_resolution(ct, ("www",), "example.com", cap=10)
    assert to_resolve == ["www.example.com", "alpha.example.com", "zeta.example.com", "old.example.com"]
    assert skipped == []


def test_selection_deduplicates_names_in_both_sources():
    ct = {"www.example.com": True}
    to_resolve, _ = _select_for_resolution(ct, ("www",), "example.com", cap=10)
    assert to_resolve == ["www.example.com"]


def test_selection_splits_at_cap():
    ct = {f"h{i}.example.com": False for i in range(5)}
    to_resolve, skipped = _select_for_resolution(ct, ("www",), "example.com", cap=3)
    assert len(to_resolve) == 3
    assert len(skipped) == 3
    assert to_resolve[0] == "www.example.com"


# ============================================================================
# _is_wildcard_match
# ============================================================================

@pytest.mark.parametrize("ips, wildcard_ips, expected", [
    (["1.2.3.4"], ["1.2.3.4"], True),                  # same answer as wildcard
    (["1.2.3.4"], ["1.2.3.4", "1.2.3.5"], True),        # subset of wildcard answer
    (["9.9.9.9"], ["1.2.3.4"], False),                 # distinct, real host
    (["1.2.3.4", "9.9.9.9"], ["1.2.3.4"], False),       # partly distinct
    ([], ["1.2.3.4"], False),                          # did not resolve
    (None, ["1.2.3.4"], False),                        # not resolved (cap)
    (["1.2.3.4"], [], False),                          # no wildcard DNS
])
def test_wildcard_match(ips, wildcard_ips, expected):
    assert _is_wildcard_match(ips, wildcard_ips) is expected


# ============================================================================
# _fetch_crtsh (requests.get replaced with a fake)
# ============================================================================

class FakeResponse:
    """Stand-in for requests.Response with just what _fetch_crtsh uses."""

    def __init__(self, status_code=200, payload=None, raises=False):
        self.status_code = status_code
        self._payload = payload
        self._raises = raises

    def json(self):
        if self._raises:
            raise ValueError("not JSON")
        return self._payload


def test_fetch_returns_parsed_list(monkeypatch):
    captured = {}

    def fake_get(url, params, headers, timeout):
        captured["params"] = params
        return FakeResponse(payload=[cert("www.example.com")])

    monkeypatch.setattr(subdomains.requests, "get", fake_get)
    assert subdomains._fetch_crtsh("example.com") == [cert("www.example.com")]
    assert captured["params"] == {"q": "%.example.com", "output": "json"}


@pytest.mark.parametrize("response", [
    FakeResponse(status_code=503),                     # crt.sh overloaded
    FakeResponse(status_code=429),                     # rate limited
    FakeResponse(raises=True),                         # HTML error page
    FakeResponse(payload={"error": "unexpected"}),     # JSON, but not a list
])
def test_fetch_returns_none_on_bad_responses(monkeypatch, response):
    monkeypatch.setattr(subdomains.requests, "get", lambda *a, **k: response)
    assert subdomains._fetch_crtsh("example.com") is None


@pytest.mark.parametrize("exc", [requests.exceptions.Timeout, requests.exceptions.ConnectionError])
def test_fetch_returns_none_on_network_errors(monkeypatch, exc):
    def boom(*args, **kwargs):
        raise exc()

    monkeypatch.setattr(subdomains.requests, "get", boom)
    assert subdomains._fetch_crtsh("example.com") is None


def test_fetch_empty_list_is_not_failure(monkeypatch):
    """No certificates is a result, distinct from a failed lookup"""
    monkeypatch.setattr(subdomains.requests, "get", lambda *a, **k: FakeResponse(payload=[]))
    assert subdomains._fetch_crtsh("example.com") == []


def sequence(*outcomes):
    """
    Fake requests.get that walks through outcomes on successive calls.
    Each outcome is a FakeResponse to return or an exception class to raise.
    Also records how many times it was called.
    """
    calls = []

    def fake_get(*args, **kwargs):
        outcome = outcomes[len(calls)]
        calls.append(outcome)
        if isinstance(outcome, type) and issubclass(outcome, Exception):
            raise outcome()
        return outcome

    return fake_get, calls


@pytest.mark.parametrize("first_failure", [
    FakeResponse(status_code=502),
    FakeResponse(status_code=429),
    requests.exceptions.Timeout,
    requests.exceptions.ConnectionError,
])
def test_fetch_retries_temporary_failure_then_succeeds(monkeypatch, no_retry_sleep, first_failure):
    fake_get, calls = sequence(first_failure, FakeResponse(payload=[cert("www.example.com")]))
    monkeypatch.setattr(subdomains.requests, "get", fake_get)
    assert subdomains._fetch_crtsh("example.com") == [cert("www.example.com")]
    assert len(calls) == 2
    assert no_retry_sleep == [subdomains.CRTSH_RETRY_DELAY_SECONDS]


def test_fetch_gives_up_after_max_attempts(monkeypatch, no_retry_sleep):
    fake_get, calls = sequence(*[FakeResponse(status_code=502)] * subdomains.CRTSH_MAX_ATTEMPTS)
    monkeypatch.setattr(subdomains.requests, "get", fake_get)
    assert subdomains._fetch_crtsh("example.com") is None
    assert len(calls) == subdomains.CRTSH_MAX_ATTEMPTS
    # Pauses happen between attempts, never after the last one.
    assert len(no_retry_sleep) == subdomains.CRTSH_MAX_ATTEMPTS - 1


@pytest.mark.parametrize("permanent_failure", [
    FakeResponse(status_code=404),                     # not a "busy" status
    FakeResponse(raises=True),                         # body is not JSON
    FakeResponse(payload={"error": "unexpected"}),     # JSON, but not a list
    requests.exceptions.InvalidURL,                    # will never fix itself
])
def test_fetch_does_not_retry_permanent_failures(monkeypatch, no_retry_sleep, permanent_failure):
    fake_get, calls = sequence(permanent_failure, FakeResponse(payload=[]))
    monkeypatch.setattr(subdomains.requests, "get", fake_get)
    assert subdomains._fetch_crtsh("example.com") is None
    assert len(calls) == 1
    assert no_retry_sleep == []


def test_fetch_success_makes_one_request(monkeypatch, no_retry_sleep):
    fake_get, calls = sequence(FakeResponse(payload=[]))
    monkeypatch.setattr(subdomains.requests, "get", fake_get)
    assert subdomains._fetch_crtsh("example.com") == []
    assert len(calls) == 1
    assert no_retry_sleep == []


# ============================================================================
# get_subdomains coordinator (both network functions replaced)
# ============================================================================

def run_stage(monkeypatch, ct_entries, dns_answers, wildcard_ips=()):
    """
    Run get_subdomains with fake network functions.

    ct_entries:   what crt.sh returns (None simulates an outage)
    dns_answers:  {hostname: [ips]}; unlisted names do not resolve
    wildcard_ips: what any non-existent name resolves to (wildcard DNS)
    """
    def fake_resolve(name):
        if name in dns_answers:
            return dns_answers[name]
        return list(wildcard_ips)

    monkeypatch.setattr(subdomains, "_fetch_crtsh", lambda domain: ct_entries)
    monkeypatch.setattr(subdomains, "_resolve_a", fake_resolve)
    return subdomains.get_subdomains("example.com")


def by_name(result):
    return {f["name"]: f for f in result["findings"]}


def test_stage_reports_ct_names_and_resolved_common_names(monkeypatch):
    result = run_stage(
        monkeypatch,
        ct_entries=[cert("app.example.com"), cert("old.example.com", PAST)],
        dns_answers={"app.example.com": ["10.0.0.1"], "www.example.com": ["10.0.0.2"]},
    )
    found = by_name(result)
    assert found["app.example.com"]["ips"] == ["10.0.0.1"]
    assert found["app.example.com"]["cert_status"] == "current"
    assert found["old.example.com"]["ips"] == []            # in CT, gone from DNS
    assert found["old.example.com"]["cert_status"] == "historical"
    assert found["www.example.com"]["sources"] == ["common"]
    assert "mail.example.com" not in found                  # guessed, did not resolve
    assert result["ct_status"] == "ok"


def test_stage_merges_sources_for_names_in_both(monkeypatch):
    result = run_stage(
        monkeypatch,
        ct_entries=[cert("www.example.com")],
        dns_answers={"www.example.com": ["10.0.0.2"]},
    )
    assert by_name(result)["www.example.com"]["sources"] == ["ct", "common"]


def test_stage_suppresses_common_names_under_wildcard_dns(monkeypatch):
    """Under wildcard DNS every guess resolves; none should be reported"""
    result = run_stage(monkeypatch, ct_entries=[], dns_answers={}, wildcard_ips=["5.5.5.5"])
    assert result["findings"] == []
    assert result["wildcard_dns_ips"] == ["5.5.5.5"]


def test_stage_flags_ct_names_matching_wildcard(monkeypatch):
    result = run_stage(
        monkeypatch,
        ct_entries=[cert("gone.example.com", PAST)],
        dns_answers={},
        wildcard_ips=["5.5.5.5"],
    )
    assert by_name(result)["gone.example.com"]["wildcard_match"] is True


def test_stage_survives_crtsh_outage(monkeypatch):
    result = run_stage(monkeypatch, ct_entries=None, dns_answers={"vpn.example.com": ["10.0.0.9"]})
    assert result["ct_status"] == "failed"
    assert list(by_name(result)) == ["vpn.example.com"]
