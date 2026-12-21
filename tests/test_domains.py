# Copyright 2026 University of Maine System
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""Tests for certinext.domains.Domain and DomainAccessor."""

from datetime import datetime, timezone
from typing import Any
from unittest.mock import MagicMock

import pytest
from structlog.testing import capture_logs

from certinext.domains import DcvInfo, Domain, DomainAccessor, filter_needs_dcv
from tests.conftest import (
    FAR_FUTURE_VALID_TILL,
    PAST_VALID_TILL,
    SAMPLE_DCV_PENDING_WITH_TOKEN,
    SAMPLE_DCV_UNSET,
    SAMPLE_DCV_VERIFIED,
    SAMPLE_DOMAIN_DATA,
    SAMPLE_DOMAIN_DATA_2,
    SAMPLE_DOMAIN_DETAIL_DATA,
)


class TestDomainProperties:
    """Domain exposes all API fields as typed properties."""

    def test_id(self, domain: Domain) -> None:
        """id returns the domainId from the API response."""
        assert domain.id == SAMPLE_DOMAIN_DATA["domainId"]

    def test_name(self, domain: Domain) -> None:
        """name returns the domainName from the API response."""
        assert domain.name == SAMPLE_DOMAIN_DATA["domainName"]

    def test_organization_id(self, domain: Domain) -> None:
        """organization_id returns the organizationId from the API response."""
        assert domain.organization_id == SAMPLE_DOMAIN_DATA["organizationId"]

    def test_organization_name(self, domain: Domain) -> None:
        """organization_name returns the organizationName from the API response."""
        assert domain.organization_name == SAMPLE_DOMAIN_DATA["organizationName"]

    def test_status(self, domain: Domain) -> None:
        """status returns the status field from the API response."""
        assert domain.status == "ACTIVE"

    def test_dcv_status(self, domain: Domain) -> None:
        """dcv_status returns the dcvStatus field from the API response."""
        assert domain.dcv_status == "VERIFIED"

    def test_created_at_is_datetime(self, domain: Domain) -> None:
        """created_at returns a datetime object."""
        assert isinstance(domain.created_at, datetime)

    def test_created_at_value(self, domain: Domain) -> None:
        """created_at parses the ISO 8601 timestamp to a correct UTC datetime."""
        expected = datetime(2026, 5, 4, 21, 27, 14, tzinfo=timezone.utc)
        assert domain.created_at == expected

    def test_created_at_none_when_missing(self, mock_client: MagicMock) -> None:
        """created_at returns None when the createdAt field is absent."""
        d = Domain.from_payload(mock_client, {"domainId": "abc"})
        assert d.created_at is None

    def test_name_setter(self, domain: Domain) -> None:
        """Setting name updates the local object without calling the API."""
        domain.name = "new.example.edu"
        assert domain.name == "new.example.edu"

    def test_dcv_expires_from_valid_till(self, mock_client: MagicMock) -> None:
        """dcv_expires reads validTill and returns a UTC-aware datetime."""
        d = Domain.from_payload(mock_client, dict(SAMPLE_DOMAIN_DATA))
        exp = d.dcv_expires
        assert exp is not None
        assert exp == datetime(2099, 12, 31, 0, 0, 0, tzinfo=timezone.utc)

    def test_dcv_expires_none_when_missing(self, mock_client: MagicMock) -> None:
        """dcv_expires returns None when validTill is absent (e.g. PENDING domain)."""
        d = Domain.from_payload(mock_client, dict(SAMPLE_DOMAIN_DATA_2))
        assert d.dcv_expires is None

    def test_verified_at_from_detail_response(self, mock_client: MagicMock) -> None:
        """verified_at reads verifiedAt from the detail-endpoint response shape."""
        d = Domain.from_payload(mock_client, dict(SAMPLE_DOMAIN_DETAIL_DATA))
        vat = d.verified_at
        assert vat is not None
        assert vat == datetime(2026, 5, 29, 18, 59, 0, tzinfo=timezone.utc)

    def test_verified_at_none_when_missing(self, mock_client: MagicMock) -> None:
        """verified_at returns None when verifiedAt is absent (e.g. PENDING domain)."""
        d = Domain.from_payload(mock_client, dict(SAMPLE_DOMAIN_DATA_2))
        assert d.verified_at is None

    def test_dcv_expires_soon_true_within_threshold(self, mock_client: MagicMock) -> None:
        """dcv_expires_soon returns True when expiry is within the given days."""
        # PAST_VALID_TILL is always in the past, so always within any positive threshold.
        d = Domain.from_payload(mock_client, {"validTill": PAST_VALID_TILL})
        assert d.dcv_expires_soon(30) is True

    def test_dcv_expires_soon_false_far_future(self, mock_client: MagicMock) -> None:
        """dcv_expires_soon returns False when expiry is far in the future."""
        d = Domain.from_payload(mock_client, {"validTill": FAR_FUTURE_VALID_TILL})
        assert d.dcv_expires_soon(30) is False

    def test_dcv_expires_soon_false_when_no_expiry(self, mock_client: MagicMock) -> None:
        """dcv_expires_soon returns False when dcv_expires is None."""
        d = Domain.from_payload(mock_client, dict(SAMPLE_DOMAIN_DATA_2))
        assert d.dcv_expires_soon(30) is False

    def test_missing_fields_return_none(self, mock_client: MagicMock) -> None:
        """All properties return None when constructed with an empty dict."""
        d = Domain.from_payload(mock_client, {})
        assert d.id is None
        assert d.name is None
        assert d.organization_id is None
        assert d.organization_name is None
        assert d.status is None
        assert d.dcv_status is None
        assert d.created_at is None
        assert d.dcv_expires is None
        assert d.verified_at is None


class TestDomainDunderMethods:
    """Domain.__str__ and __repr__ produce useful output."""

    def test_str_contains_name(self, domain: Domain) -> None:
        """str(domain) includes the domain name."""
        assert "umaine.edu" in str(domain)

    def test_str_contains_status(self, domain: Domain) -> None:
        """str(domain) includes the status."""
        assert "ACTIVE" in str(domain)

    def test_str_contains_dcv_status(self, domain: Domain) -> None:
        """str(domain) includes the DCV status."""
        assert "VERIFIED" in str(domain)

    def test_str_contains_organization(self, domain: Domain) -> None:
        """str(domain) includes the organization name."""
        assert "University of Maine System" in str(domain)

    def test_repr_contains_key_fields(self, domain: Domain) -> None:
        """repr(domain) starts with Domain( and shows name and status."""
        r = repr(domain)
        assert r.startswith("Domain(")
        assert "name=" in r
        assert "status=" in r

    def test_print_does_not_raise(self, domain: Domain) -> None:
        """print(domain) does not raise."""
        print(domain)


class TestDomainHelpers:
    """Domain.as_dict() and to_row() return the expected structures."""

    def test_as_dict_returns_raw_data(self, domain: Domain) -> None:
        """as_dict() returns the same dict that was passed to the constructor."""
        raw = dict(SAMPLE_DOMAIN_DATA)
        d = Domain.from_payload(MagicMock(), raw)
        assert d.as_dict() is raw

    def test_to_row_keys(self, domain: Domain) -> None:
        """to_row() returns a dict with the expected column keys."""
        row = domain.to_row()
        assert set(row.keys()) == {
            "id", "name", "status", "dcv_status", "dcv_expires", "organization", "created_at", "validated_by",
        }

    def test_to_row_values_are_strings(self, domain: Domain) -> None:
        """to_row() returns only string values."""
        assert all(isinstance(v, str) for v in domain.to_row().values())

    def test_to_row_name(self, domain: Domain) -> None:
        """to_row()['name'] matches domain.name."""
        assert domain.to_row()["name"] == "umaine.edu"


class TestDomainNeedsDcv:
    """Domain.needs_dcv reflects whether a domain requires DCV verification."""

    def _domain(self, client: MagicMock, status: str, dcv_status: str) -> Domain:
        return Domain.from_payload(client, {"domainId": "x", "status": status, "dcvStatus": dcv_status})

    def test_active_pending_needs_dcv(self, mock_client: MagicMock) -> None:
        """ACTIVE + PENDING → needs_dcv is True."""
        assert self._domain(mock_client, "ACTIVE", "PENDING").needs_dcv is True

    def test_active_verified_does_not_need_dcv(self, mock_client: MagicMock) -> None:
        """ACTIVE + VERIFIED → needs_dcv is False."""
        assert self._domain(mock_client, "ACTIVE", "VERIFIED").needs_dcv is False

    def test_inactive_pending_does_not_need_dcv(self, mock_client: MagicMock) -> None:
        """INACTIVE domain is excluded even if DCV status is PENDING."""
        assert self._domain(mock_client, "INACTIVE", "PENDING").needs_dcv is False

    def test_active_failed_needs_dcv(self, mock_client: MagicMock) -> None:
        """ACTIVE + FAILED → needs_dcv is True (any non-VERIFIED status counts)."""
        assert self._domain(mock_client, "ACTIVE", "FAILED").needs_dcv is True

    def test_sample_domain_data_does_not_need_dcv(self, domain: Domain) -> None:
        """The standard fixture (ACTIVE/VERIFIED) has needs_dcv False."""
        assert domain.needs_dcv is False

    def test_sample_domain_data_2_needs_dcv(self, mock_client: MagicMock) -> None:
        """SAMPLE_DOMAIN_DATA_2 (ACTIVE/PENDING) has needs_dcv True."""
        from tests.conftest import SAMPLE_DOMAIN_DATA_2
        d = Domain.from_payload(mock_client, dict(SAMPLE_DOMAIN_DATA_2))
        assert d.needs_dcv is True

    def test_missing_status_does_not_need_dcv(self, mock_client: MagicMock) -> None:
        """Domain with no status field has needs_dcv False (None != 'ACTIVE')."""
        d = Domain.from_payload(mock_client, {})
        assert d.needs_dcv is False


class TestDomainDcvCoveringParent:
    """Domain.dcv_covering_parent() finds the closest same-org registered ancestor."""

    def _domain(self, client: MagicMock, name: str, org_id: str = "org-1") -> Domain:
        return Domain.from_payload(client, {"domainName": name, "organizationId": org_id})

    def test_no_ancestor_returns_none(self, mock_client: MagicMock) -> None:
        """A domain with no registered ancestor returns None."""
        d = self._domain(mock_client, "sub.example.com")
        assert d.dcv_covering_parent([d]) is None

    def test_direct_parent_returns_parent(self, mock_client: MagicMock) -> None:
        """A domain whose immediate parent is registered (same org) returns that parent's name."""
        parent = self._domain(mock_client, "example.com")
        child = self._domain(mock_client, "sub.example.com")
        assert child.dcv_covering_parent([parent, child]) == "example.com"

    def test_returns_closest_ancestor(self, mock_client: MagicMock) -> None:
        """When both a grandparent and parent are registered, the closer parent wins."""
        grandparent = self._domain(mock_client, "example.com")
        parent = self._domain(mock_client, "sub.example.com")
        child = self._domain(mock_client, "leaf.sub.example.com")
        assert child.dcv_covering_parent([grandparent, parent, child]) == "sub.example.com"

    def test_falls_back_to_grandparent_when_parent_not_registered(self, mock_client: MagicMock) -> None:
        """When only the grandparent is registered, it is returned."""
        grandparent = self._domain(mock_client, "example.com")
        child = self._domain(mock_client, "leaf.sub.example.com")
        assert child.dcv_covering_parent([grandparent, child]) == "example.com"

    def test_ancestor_in_different_org_does_not_cover(self, mock_client: MagicMock) -> None:
        """A same-named ancestor registered under a different organization does not cover this domain."""
        parent = self._domain(mock_client, "example.com", org_id="org-2")
        child = self._domain(mock_client, "sub.example.com", org_id="org-1")
        assert child.dcv_covering_parent([parent, child]) is None

    def test_check_ns_true_blocks_inheritance_when_ns_records_found(
        self, mock_client: MagicMock, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """check_ns=True treats a domain with its own NS records as not inheriting, even with a covering ancestor."""
        monkeypatch.setattr("certinext.models.domains._has_ns_records", lambda name: True)
        parent = self._domain(mock_client, "example.com")
        child = self._domain(mock_client, "sub.example.com")
        assert child.dcv_covering_parent([parent, child], check_ns=True) is None

    def test_check_ns_false_is_the_default_and_ignores_ns_records(
        self, mock_client: MagicMock, monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """check_ns defaults to False, so NS records don't block a same-org covering ancestor."""
        monkeypatch.setattr("certinext.models.domains._has_ns_records", lambda name: True)
        parent = self._domain(mock_client, "example.com")
        child = self._domain(mock_client, "sub.example.com")
        assert child.dcv_covering_parent([parent, child]) == "example.com"
        assert child.dcv_covering_parent([parent, child], check_ns=False) == "example.com"


class TestFilterNeedsDcv:
    """filter_needs_dcv() excludes domains covered by a same-org registered ancestor."""

    def _domain(self, client: MagicMock, name: str, org_id: str = "org-1") -> Domain:
        return Domain.from_payload(client, {"domainName": name, "organizationId": org_id})

    def test_excludes_domain_with_covering_ancestor(self, mock_client: MagicMock) -> None:
        """A pending domain covered by a registered ancestor is excluded."""
        parent = self._domain(mock_client, "example.com")
        child = self._domain(mock_client, "sub.example.com")
        assert filter_needs_dcv([child], [parent, child]) == []

    def test_includes_domain_without_covering_ancestor(self, mock_client: MagicMock) -> None:
        """A pending domain with no registered ancestor is included."""
        root = self._domain(mock_client, "example.com")
        assert filter_needs_dcv([root], [root]) == [root]

    def test_includes_domain_covered_only_in_different_org(self, mock_client: MagicMock) -> None:
        """A pending domain whose only same-named ancestor is in a different org is included."""
        parent = self._domain(mock_client, "example.com", org_id="org-2")
        child = self._domain(mock_client, "sub.example.com", org_id="org-1")
        assert filter_needs_dcv([child], [parent, child]) == [child]


class TestDomainAPIMethods:
    """Domain API methods delegate to the underlying client with the correct paths."""

    def test_refresh_calls_get(self, domain: Domain, mock_client: MagicMock) -> None:
        """refresh() calls GET /domains/{id} and updates _data."""
        updated = dict(SAMPLE_DOMAIN_DATA)
        updated["status"] = "INACTIVE"
        mock_client.get.return_value = updated
        result = domain.refresh()
        mock_client.get.assert_called_once_with(f"/api/certinext/v2/domains/{domain.id}")
        assert result is domain
        assert domain.status == "INACTIVE"

    def test_deactivate_calls_post(self, domain: Domain, mock_client: MagicMock) -> None:
        """deactivate() calls POST /domains/{id}/deactivate."""
        mock_client.post.return_value = dict(SAMPLE_DOMAIN_DATA)
        result = domain.deactivate()
        mock_client.post.assert_called_once_with(f"/api/certinext/v2/domains/{domain.id}/deactivate")
        assert result is domain

    def test_get_dcv_calls_get(self, domain: Domain, mock_client: MagicMock) -> None:
        """get_dcv() calls GET /domains/{id}/dcv and returns a DcvInfo."""
        mock_client.get.return_value = dict(SAMPLE_DCV_PENDING_WITH_TOKEN)
        result = domain.get_dcv()
        mock_client.get.assert_called_once_with(f"/api/certinext/v2/domains/{domain.id}/dcv")
        assert isinstance(result, DcvInfo)
        assert result.method == "DNS-TXT"
        assert result.token == "9B2CA888948836F803ECEA19F0AAEE0B"
        assert result.host == ""

    def test_get_dcv_parses_token_expiry(self, domain: Domain, mock_client: MagicMock) -> None:
        """get_dcv() parses tokenExpiry into a timezone-aware UTC datetime."""
        mock_client.get.return_value = {
            "dcvMethod": "DNS-TXT",
            "txtToken": "abc123",
            "tokenExpiry": "2026-08-01T00:00:00Z",
        }
        result = domain.get_dcv()
        assert result.token_expiry == datetime(2026, 8, 1, tzinfo=timezone.utc)

    def test_get_dcv_token_expiry_none_when_missing(self, domain: Domain, mock_client: MagicMock) -> None:
        """get_dcv() leaves token_expiry as None when tokenExpiry is absent."""
        mock_client.get.return_value = dict(SAMPLE_DCV_PENDING_WITH_TOKEN)
        result = domain.get_dcv()
        assert result.token_expiry is None

    def test_get_dcv_verified_domain_returns_method_no_token(self, domain: Domain, mock_client: MagicMock) -> None:
        """VERIFIED domain: GET /dcv returns the method but no token (challenge consumed)."""
        mock_client.get.return_value = dict(SAMPLE_DCV_VERIFIED)
        result = domain.get_dcv()
        assert result.method == "DNS-TXT"
        assert result.token == ""

    def test_get_dcv_unset_returns_empty_dcvinfo(self, domain: Domain, mock_client: MagicMock) -> None:
        """Freshly created domain with no DCV method: GET /dcv returns empty dict."""
        mock_client.get.return_value = dict(SAMPLE_DCV_UNSET)
        result = domain.get_dcv()
        assert result.method == ""
        assert result.token == ""

    def test_get_dcv_handles_fallback_dcvmethod_field(self, domain: Domain, mock_client: MagicMock) -> None:
        """get_dcv() also accepts the legacy dcvMethod field name."""
        mock_client.get.return_value = {"dcvMethod": "DNS-TXT", "txtToken": "abc123"}
        result = domain.get_dcv()
        assert result.method == "DNS-TXT"
        assert result.token == "abc123"

    def test_get_dcv_returns_empty_dcvinfo_on_bad_response(self, domain: Domain, mock_client: MagicMock) -> None:
        """get_dcv() returns a DcvInfo with empty strings when the API returns a non-dict."""
        mock_client.get.return_value = None
        result = domain.get_dcv()
        assert isinstance(result, DcvInfo)
        assert result.method == ""
        assert result.token == ""
        assert result.host == ""

    @pytest.mark.parametrize("wire_method", ["dns-cname", "dns-persist"])
    def test_get_dcv_unknown_method_warns_instead_of_raising(
        self, domain: Domain, mock_client: MagicMock, wire_method: str
    ) -> None:
        """get_dcv() returns unknown methods (spec enums 2026-07-13) as-is with a warning."""
        mock_client.get.return_value = {"dcvMethod": wire_method, "txtToken": "abc123"}
        with capture_logs() as logs:
            result = domain.get_dcv()
        assert result.method == wire_method.upper()
        assert result.token == "abc123"
        warnings = [e for e in logs if e["log_level"] == "warning"]
        assert len(warnings) == 1
        assert warnings[0]["method"] == wire_method.upper()

    def test_change_dcv_method_rejects_unknown_method(self, domain: Domain, mock_client: MagicMock) -> None:
        """change_dcv_method() still rejects methods outside VALID_DCV_METHODS (write-strict)."""
        with pytest.raises(ValueError, match="Invalid DCV method"):
            # Deliberately outside the Literal, to exercise the runtime rejection.
            domain.change_dcv_method("DNS-PERSIST")  # type: ignore[arg-type]
        mock_client.patch.assert_not_called()

    def test_reinitiate_dcv_rejects_unsupported_current_method(
        self, domain: Domain, mock_client: MagicMock
    ) -> None:
        """reinitiate_dcv() refuses when the domain's current method is one we can't write."""
        mock_client.get.return_value = {"dcvMethod": "dns-cname", "txtToken": "abc123"}
        with capture_logs(), pytest.raises(ValueError, match="Cannot reinitiate"):
            domain.reinitiate_dcv()
        mock_client.patch.assert_not_called()

    def test_reinitiate_dcv_calls_change_then_get(self, domain: Domain, mock_client: MagicMock) -> None:
        """reinitiate_dcv() calls change_dcv_method then get_dcv and returns fresh DcvInfo."""
        # First call is get_dcv() inside reinitiate_dcv to discover the current method
        mock_client.get.side_effect = [
            dict(SAMPLE_DCV_VERIFIED),           # get_dcv() → method=dns-txt, no token
            dict(SAMPLE_DCV_PENDING_WITH_TOKEN),  # get_dcv() after reset → fresh token
        ]
        mock_client.patch.return_value = dict(SAMPLE_DCV_PENDING_WITH_TOKEN)
        result = domain.reinitiate_dcv()
        assert result.method == "DNS-TXT"
        assert result.token == "9B2CA888948836F803ECEA19F0AAEE0B"
        mock_client.patch.assert_called_once_with(
            f"/api/certinext/v2/domains/{domain.id}/dcv/method",
            json={"dcvMethod": "dns-txt"},
        )

    def test_reinitiate_dcv_raises_when_method_unknown(self, domain: Domain, mock_client: MagicMock) -> None:
        """reinitiate_dcv() raises ValueError when the current DCV method cannot be determined."""
        mock_client.get.return_value = dict(SAMPLE_DCV_UNSET)
        with pytest.raises(ValueError, match="current method"):
            domain.reinitiate_dcv()

    def test_verify_calls_post(self, domain: Domain, mock_client: MagicMock) -> None:
        """verify() calls POST /domains/{id}/dcv/verify."""
        mock_client.post.return_value = {"status": "verified"}
        domain.verify()
        mock_client.post.assert_called_once_with(f"/api/certinext/v2/domains/{domain.id}/dcv/verify")

    def test_change_dcv_method_calls_patch_with_method(self, domain: Domain, mock_client: MagicMock) -> None:
        """change_dcv_method() calls PATCH /domains/{id}/dcv/method with dcvMethod in lowercase."""
        mock_client.patch.return_value = {"dcvMethod": "dns-txt"}
        domain.change_dcv_method("DNS-TXT")
        mock_client.patch.assert_called_once_with(
            f"/api/certinext/v2/domains/{domain.id}/dcv/method",
            json={"dcvMethod": "dns-txt"},
        )

    def test_last_dcv_attempt_calls_get(self, domain: Domain, mock_client: MagicMock) -> None:
        """last_dcv_attempt() calls GET /domains/{id}/dcv/attempts/last."""
        mock_client.get.return_value = {"attemptedAt": "2026-05-04T21:27:14Z"}
        with pytest.warns(DeprecationWarning):
            domain.last_dcv_attempt()
        mock_client.get.assert_called_once_with(f"/api/certinext/v2/domains/{domain.id}/dcv/attempts/last")

    def test_dcv_attempt_history_calls_get(self, domain: Domain, mock_client: MagicMock) -> None:
        """dcv_attempt_history() calls GET /domains/{id}/dcv/attempts."""
        mock_client.get.return_value = []
        with pytest.warns(DeprecationWarning):
            domain.dcv_attempt_history()
        mock_client.get.assert_called_once_with(f"/api/certinext/v2/domains/{domain.id}/dcv/attempts")


class TestDomainAccessorList:
    """DomainAccessor.list() returns Domain objects from the API response."""

    def test_returns_list_of_domain_objects(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list() wraps each item in a Domain and returns a list."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA, SAMPLE_DOMAIN_DATA_2]
        domains = accessor.get_list()
        assert len(domains) == 2
        assert all(isinstance(d, Domain) for d in domains)

    def test_handles_paginated_dict_response(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list handles responses where the domain list is nested inside a dict."""
        mock_client.get.return_value = {
            "total": 2,
            "domains": [SAMPLE_DOMAIN_DATA, SAMPLE_DOMAIN_DATA_2],
        }
        domains = accessor.get_list()
        assert len(domains) == 2

    def test_passes_offset_and_limit(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list() forwards offset and limit as query parameters."""
        mock_client.get.return_value = []
        accessor.get_list(offset=10, limit=5)
        mock_client.get.assert_called_once_with("/api/certinext/v2/domains", params={"offset": 10, "limit": 5})

    def test_no_params_paginates_with_sortby_domainname(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list() with no offset/limit pages under an explicit sortBy=domainName sort."""
        mock_client.get.return_value = []
        accessor.get_list()
        mock_client.get.assert_called_once_with(
            "/api/certinext/v2/domains",
            params={"sortBy": "domainName", "sortDir": "asc", "limit": 100, "offset": 0},
        )

    def test_returns_empty_list_when_no_domains(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list returns an empty list when the API returns an empty array."""
        mock_client.get.return_value = []
        assert accessor.get_list() == []

    def test_pattern_filters_by_exact_name(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list(pattern=) returns only domains whose name fully matches the pattern."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA, SAMPLE_DOMAIN_DATA_2]
        result = accessor.get_list(pattern="umaine\\.edu")
        assert len(result) == 1
        assert result[0].name == "umaine.edu"

    def test_pattern_alternation_matches_multiple(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list(pattern=) with alternation returns all matching domains."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA, SAMPLE_DOMAIN_DATA_2]
        result = accessor.get_list(pattern="umaine\\.edu|maine\\.edu")
        assert len(result) == 2

    def test_pattern_is_case_insensitive(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list(pattern=) matches regardless of case."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA]
        result = accessor.get_list(pattern="UMAINE\\.EDU")
        assert len(result) == 1

    def test_pattern_no_match_returns_empty(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list(pattern=) returns an empty list when no domains match."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA, SAMPLE_DOMAIN_DATA_2]
        assert accessor.get_list(pattern="notfound\\.edu") == []

    def test_pattern_none_returns_all(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list(pattern=None) returns all domains unfiltered."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA, SAMPLE_DOMAIN_DATA_2]
        assert len(accessor.get_list(pattern=None)) == 2

    def test_pattern_wildcard_matches_subdomain(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list(pattern=) supports regex wildcards for subdomain matching."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA, SAMPLE_DOMAIN_DATA_2]
        result = accessor.get_list(pattern=r".*\.edu")
        assert len(result) == 2

    def test_search_passed_as_query_param(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list(search=) forwards the value as the 'search' query parameter."""
        mock_client.get.return_value = []
        accessor.get_list(search="maine.edu")
        mock_client.get.assert_called_once_with(
            "/api/certinext/v2/domains",
            params={"sortBy": "domainName", "sortDir": "asc", "limit": 100, "search": "maine.edu", "offset": 0},
        )

    def test_domain_status_passed_as_query_param(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list(domain_status=) forwards the value as the 'domainStatus' query parameter."""
        mock_client.get.return_value = []
        accessor.get_list(domain_status="ACTIVE")
        mock_client.get.assert_called_once_with(
            "/api/certinext/v2/domains",
            params={"sortBy": "domainName", "sortDir": "asc", "limit": 100, "domainStatus": "ACTIVE", "offset": 0},
        )

    def test_dcv_status_passed_as_query_param(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list(dcv_status=) forwards the value as the 'dcvStatus' query parameter."""
        mock_client.get.return_value = []
        accessor.get_list(dcv_status="PENDING")
        mock_client.get.assert_called_once_with(
            "/api/certinext/v2/domains",
            params={"sortBy": "domainName", "sortDir": "asc", "limit": 100, "dcvStatus": "PENDING", "offset": 0},
        )

    def test_server_side_params_combined(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """list() can combine search, domain_status, and dcv_status in a single call."""
        mock_client.get.return_value = []
        accessor.get_list(search="maine", domain_status="ACTIVE", dcv_status="PENDING,REJECTED")
        mock_client.get.assert_called_once_with(
            "/api/certinext/v2/domains",
            params={
                "sortBy": "domainName",
                "sortDir": "asc",
                "limit": 100,
                "search": "maine",
                "domainStatus": "ACTIVE",
                "dcvStatus": "PENDING,REJECTED",
                "offset": 0,
            },
        )


def _domain_row(idx: int) -> dict[str, Any]:
    """Build a minimal, uniquely-identified domain row for pagination tests.

    Args:
        idx: Distinguishes this row's id/name from every other generated row.

    Returns:
        A dict shaped like a single row of the Domains list API response.
    """
    return dict(SAMPLE_DOMAIN_DATA, domainId=f"id-{idx}", domainName=f"domain-{idx}.edu")


class TestDomainAccessorListPagination:
    """get_list() with no offset/limit pages the whole account under sortBy=domainName."""

    def test_paginates_across_multiple_pages(
        self,
        accessor: DomainAccessor,
        mock_client: MagicMock,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """Accumulates rows across pages, stopping at the first short page."""
        monkeypatch.setattr("certinext.domains._LIST_PAGE_SIZE", 2)
        pages = [
            [_domain_row(1), _domain_row(2)],
            [_domain_row(3), _domain_row(4)],
            [_domain_row(5)],  # short page: fewer rows than the page size
            [],  # boundary re-fetch: domain-2.edu
            [],  # boundary re-fetch: domain-4.edu
        ]
        mock_client.get.side_effect = pages
        result = accessor.get_list()
        assert [d.id for d in result] == ["id-1", "id-2", "id-3", "id-4", "id-5"]
        assert mock_client.get.call_count == 5
        offsets_used = [call.kwargs["params"]["offset"] for call in mock_client.get.call_args_list[:3]]
        assert offsets_used == [0, 2, 4]
        refetches = [call.kwargs["params"] for call in mock_client.get.call_args_list[3:]]
        assert [(p["search"], p["exactMatch"]) for p in refetches] == [
            ("domain-2.edu", "true"),
            ("domain-4.edu", "true"),
        ]

    def test_stops_on_empty_page(
        self, accessor: DomainAccessor, mock_client: MagicMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Stops paging as soon as a page comes back empty."""
        monkeypatch.setattr("certinext.domains._LIST_PAGE_SIZE", 2)
        pages = [[_domain_row(1), _domain_row(2)], [], []]  # last: boundary re-fetch
        mock_client.get.side_effect = pages
        result = accessor.get_list()
        assert [d.id for d in result] == ["id-1", "id-2"]
        assert mock_client.get.call_count == 3

    def test_dedupes_rows_repeated_across_pages(
        self, accessor: DomainAccessor, mock_client: MagicMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A row echoed on a second page (residual ordering drift) is not double-counted."""
        monkeypatch.setattr("certinext.domains._LIST_PAGE_SIZE", 2)
        overlapping_row = _domain_row(2)
        pages = [
            [_domain_row(1), overlapping_row],
            [overlapping_row, _domain_row(3)],
            [],
            [overlapping_row],  # boundary re-fetch of domain-2.edu echoes the same id
            [],  # boundary re-fetch of domain-3.edu
        ]
        mock_client.get.side_effect = pages
        result = accessor.get_list()
        assert [d.id for d in result] == ["id-1", "id-2", "id-3"]

    def test_boundary_refetch_recovers_row_tied_on_name(
        self, accessor: DomainAccessor, mock_client: MagicMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A same-name row (one per CA, #38) skipped by a tie at a page boundary is recovered."""
        monkeypatch.setattr("certinext.domains._LIST_PAGE_SIZE", 2)
        emsign = dict(SAMPLE_DOMAIN_DATA, domainId="id-em", domainName="maine.edu")
        sslcom = dict(emsign, domainId="id-ssl", validatedBy="SSLCOM")
        other = dict(SAMPLE_DOMAIN_DATA, domainId="id-x", domainName="maine.edux")
        pages = [
            [_domain_row(1), emsign],  # page 1 ends on the tied name
            [emsign, other],  # tie re-ordered: emsign repeated, sslcom skipped
            [],
            [emsign, sslcom],  # exact re-fetch of maine.edu returns both records (a full page)
            [],  # ...so it pages on, to an empty page
            [],  # exact re-fetch of maine.edux
        ]
        mock_client.get.side_effect = pages
        result = accessor.get_list()
        assert sorted(d.id or "" for d in result) == ["id-1", "id-em", "id-ssl", "id-x"]
        # The exact re-fetch paged: its second request asked for offset 2.
        refetch = [c.kwargs["params"] for c in mock_client.get.call_args_list if "exactMatch" in c.kwargs["params"]]
        assert [(p["search"], p["offset"]) for p in refetch] == [("maine.edu", 0), ("maine.edu", 2), ("maine.edux", 0)]

    def test_stops_at_defensive_page_ceiling(
        self, accessor: DomainAccessor, mock_client: MagicMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Never-shrinking pages stop at the defensive ceiling instead of looping forever."""
        monkeypatch.setattr("certinext.domains._LIST_PAGE_SIZE", 2)
        monkeypatch.setattr("certinext.domains._MAX_LIST_PAGES", 3)
        counter = iter(range(1, 100))

        def _next_page(*_args: Any, **_kwargs: Any) -> list[dict[str, Any]]:
            return [_domain_row(next(counter)), _domain_row(next(counter))]

        mock_client.get.side_effect = _next_page
        result = accessor.get_list()
        # 3 pages * page size 2; the 3 boundary re-fetches return only
        # differently-named rows, which the exact-name check discards. Each
        # re-fetch also never shrinks, so it too stops at the 3-page ceiling.
        assert len(result) == 6
        assert mock_client.get.call_count == 3 + 3 * 3

    def test_server_capping_limit_below_page_size_is_not_truncated(
        self, accessor: DomainAccessor, mock_client: MagicMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A server that returns fewer rows than ``limit`` asks for still yields every domain (#53).

        CertiNext v2.8.17 caps pages at 100 rows whatever ``limit`` says. A
        short page must not end the walk while ``totalElements`` says rows are
        missing, and the offset must advance by the rows received.
        """
        monkeypatch.setattr("certinext.domains._LIST_PAGE_SIZE", 4)

        def _capped(*_args: Any, **kwargs: Any) -> dict[str, Any]:
            params = kwargs["params"]
            if "exactMatch" in params:
                return {"content": [], "totalElements": 0}
            start = params["offset"]
            rows = [_domain_row(i) for i in range(start + 1, min(start + 2, 5) + 1)]  # 2 rows max
            return {"content": rows, "totalElements": 5, "size": params["limit"]}

        mock_client.get.side_effect = _capped
        result = accessor.get_list()
        assert [d.id for d in result] == ["id-1", "id-2", "id-3", "id-4", "id-5"]
        offsets = [c.kwargs["params"]["offset"] for c in mock_client.get.call_args_list
                   if "exactMatch" not in c.kwargs["params"]]
        assert offsets == [0, 2, 4]

    def test_short_page_reaching_total_stops(
        self, accessor: DomainAccessor, mock_client: MagicMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """A short page that reaches ``totalElements`` ends the walk without an extra request."""
        monkeypatch.setattr("certinext.domains._LIST_PAGE_SIZE", 4)
        mock_client.get.side_effect = [
            {"content": [_domain_row(1), _domain_row(2)], "totalElements": 2},
        ]
        result = accessor.get_list()
        assert [d.id for d in result] == ["id-1", "id-2"]
        assert mock_client.get.call_count == 1

    def test_repeated_short_page_with_overstated_total_stops(
        self, accessor: DomainAccessor, mock_client: MagicMock, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """An overstated total whose last short page repeats past the end stops at the repeat.

        Without the repeat guard the walk would re-request that page up to
        the defensive page ceiling.
        """
        monkeypatch.setattr("certinext.domains._LIST_PAGE_SIZE", 4)
        last = {"content": [_domain_row(1), _domain_row(2)], "totalElements": 10}
        mock_client.get.side_effect = lambda *_a, **kw: (
            {"content": [], "totalElements": 0} if "exactMatch" in kw["params"] else last
        )
        result = accessor.get_list()
        assert [d.id for d in result] == ["id-1", "id-2"]
        walk = [c for c in mock_client.get.call_args_list if "exactMatch" not in c.kwargs["params"]]
        assert len(walk) == 2  # the page, then its repeat


class TestDomainAccessorGetPendingDcv:
    """DomainAccessor.get_pending_dcv() returns only domains where needs_dcv is True."""

    def test_returns_only_pending_domains(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """get_pending_dcv() excludes already-verified domains."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA, SAMPLE_DOMAIN_DATA_2]
        result = accessor.get_pending_dcv()
        assert len(result) == 1
        assert result[0].name == "maine.edu"

    def test_returns_empty_when_all_verified(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """get_pending_dcv() returns an empty list when all domains are verified."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA]
        assert accessor.get_pending_dcv() == []

    def test_returns_all_when_all_pending(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """get_pending_dcv() returns all domains when none are verified."""
        pending_data = dict(SAMPLE_DOMAIN_DATA, dcvStatus="PENDING")
        mock_client.get.return_value = [pending_data, SAMPLE_DOMAIN_DATA_2]
        result = accessor.get_pending_dcv()
        assert len(result) == 2

    def test_returns_empty_when_no_domains(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """get_pending_dcv() returns an empty list when there are no domains."""
        mock_client.get.return_value = []
        assert accessor.get_pending_dcv() == []

    def test_excludes_inactive_domains(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """get_pending_dcv() excludes INACTIVE domains even if DCV status is PENDING."""
        inactive = dict(SAMPLE_DOMAIN_DATA_2, status="INACTIVE")
        mock_client.get.return_value = [inactive]
        assert accessor.get_pending_dcv() == []

    def test_result_contains_domain_instances(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """get_pending_dcv() returns Domain instances."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA_2]
        result = accessor.get_pending_dcv()
        assert all(isinstance(d, Domain) for d in result)

    def test_filters_domain_status_server_side_only(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """get_pending_dcv() sends domainStatus=ACTIVE server-side and no dcvStatus (R02).

        The dcvStatus half stays client-side deliberately: needs_dcv means
        anything other than VERIFIED, which the server cannot express —
        EXPIRED is not a valid dcvStatus value (vendor-confirmed, GitLab
        #135290) and unknown future statuses would be silently dropped by
        an allow-list filter.
        """
        mock_client.get.return_value = []
        accessor.get_pending_dcv()
        mock_client.get.assert_called_once_with(
            "/api/certinext/v2/domains",
            params={
                "sortBy": "domainName",
                "sortDir": "asc",
                "limit": 100,
                "domainStatus": "ACTIVE",
                "offset": 0,
            },
        )


class TestDomainAccessorGet:
    """DomainAccessor.get() resolves domains by ID or by name."""

    def test_get_by_id_calls_endpoint_directly(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """get with a domain ID calls the single-domain endpoint."""
        domain_id = SAMPLE_DOMAIN_DATA["domainId"]
        mock_client.get.return_value = dict(SAMPLE_DOMAIN_DATA)
        result = accessor.get(domain_id)
        mock_client.get.assert_called_once_with(f"/api/certinext/v2/domains/{domain_id}")
        assert isinstance(result, Domain)

    def test_get_by_name_searches_list(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """get by name calls list() and returns the matching domain."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA, SAMPLE_DOMAIN_DATA_2]
        result = accessor.get("maine.edu")
        assert result.name == "maine.edu"

    def test_get_by_name_is_case_insensitive(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """get by name matches regardless of case."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA]
        result = accessor.get("UMAINE.EDU")
        assert result.name == "umaine.edu"

    def test_get_by_name_raises_key_error_when_not_found(
        self, accessor: DomainAccessor, mock_client: MagicMock
    ) -> None:
        """get by name raises KeyError when no domain matches."""
        mock_client.get.return_value = [SAMPLE_DOMAIN_DATA]
        with pytest.raises(KeyError, match="notfound.example.edu"):
            accessor.get("notfound.example.edu")


class TestDomainAccessorCreate:
    """DomainAccessor.create() posts a new domain and returns it."""

    def test_create_posts_domain_name(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """create() POSTs domainName (the current API's field name) to the domains endpoint."""
        mock_client.post.return_value = dict(SAMPLE_DOMAIN_DATA)
        accessor.create("newdomain.example.edu")
        mock_client.post.assert_called_once_with(
            "/api/certinext/v2/domains",
            json={"domainName": "newdomain.example.edu"},
        )

    def test_create_returns_domain(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """create() returns a Domain instance."""
        mock_client.post.return_value = dict(SAMPLE_DOMAIN_DATA)
        result = accessor.create("newdomain.example.edu")
        assert isinstance(result, Domain)

    def test_create_with_organization_id(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """create() includes organizationId in the POST body when organization_id is given."""
        mock_client.post.return_value = dict(SAMPLE_DOMAIN_DATA)
        accessor.create("newdomain.example.edu", organization_id="org-123")
        _, kwargs = mock_client.post.call_args
        assert kwargs["json"] == {"domainName": "newdomain.example.edu", "organizationId": "org-123"}

    def test_create_without_organization_id_omits_field(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """create() omits organizationId from the body when not given."""
        mock_client.post.return_value = dict(SAMPLE_DOMAIN_DATA)
        accessor.create("newdomain.example.edu")
        _, kwargs = mock_client.post.call_args
        assert kwargs["json"] == {"domainName": "newdomain.example.edu"}

    def test_create_with_dcv_method(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """create() includes dcvMethod in the POST body when dcv_method is given."""
        mock_client.post.return_value = dict(SAMPLE_DOMAIN_DATA)
        accessor.create("newdomain.example.edu", dcv_method="dns-txt")
        _, kwargs = mock_client.post.call_args
        assert kwargs["json"] == {"domainName": "newdomain.example.edu", "dcvMethod": "dns-txt"}

    def test_create_with_mode_renew(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """create() includes mode in the POST body when mode is given, for renewing an ADN domain."""
        mock_client.post.return_value = dict(SAMPLE_DOMAIN_DATA)
        accessor.create(
            "maine.edu", organization_id="org-123", dcv_method="dns-txt", mode="renew"
        )
        _, kwargs = mock_client.post.call_args
        assert kwargs["json"] == {
            "domainName": "maine.edu",
            "organizationId": "org-123",
            "dcvMethod": "dns-txt",
            "mode": "renew",
        }

    def test_create_without_mode_omits_field(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """create() omits mode from the body when not given (API defaults to 'create')."""
        mock_client.post.return_value = dict(SAMPLE_DOMAIN_DATA)
        accessor.create("newdomain.example.edu")
        _, kwargs = mock_client.post.call_args
        assert "mode" not in kwargs["json"]


class TestDomainAccessorDeactivate:
    """DomainAccessor.deactivate() posts to the deactivate endpoint by ID."""

    def test_deactivate_posts_to_correct_url(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """deactivate() POSTs to /domains/{domain_id}/deactivate."""
        mock_client.post.return_value = dict(SAMPLE_DOMAIN_DATA)
        accessor.deactivate("dom-abc-123")
        mock_client.post.assert_called_once_with("/api/certinext/v2/domains/dom-abc-123/deactivate")

    def test_deactivate_returns_domain(self, accessor: DomainAccessor, mock_client: MagicMock) -> None:
        """deactivate() returns a Domain wrapping the API response."""
        mock_client.post.return_value = dict(SAMPLE_DOMAIN_DATA)
        result = accessor.deactivate("dom-abc-123")
        assert isinstance(result, Domain)


class TestDcvVerifyResultLenientCount:
    """DcvVerifyResult degrades a malformed perspective count to 0 (ADR 0005)."""

    @pytest.mark.parametrize("value", [None, "", "n/a", [], {}])
    def test_malformed_count_is_zero(self, value: Any) -> None:
        """A null, empty, or non-numeric totalPerspectivesQueried parses as 0, not an error."""
        from certinext.models.domains import DcvVerifyResult

        result = DcvVerifyResult.model_validate(
            {"overallStatus": "PENDING", "diagnostics": {"consensus": {"totalPerspectivesQueried": value}}}
        )
        assert result.perspectives_queried == 0
        assert result.overall_status == "PENDING"

    @pytest.mark.parametrize(("value", "expected"), [(5, 5), ("5", 5)])
    def test_numeric_count_kept(self, value: Any, expected: int) -> None:
        """An int or numeric-string count is kept."""
        from certinext.models.domains import DcvVerifyResult

        result = DcvVerifyResult.model_validate({"diagnostics": {"consensus": {"totalPerspectivesQueried": value}}})
        assert result.perspectives_queried == expected
