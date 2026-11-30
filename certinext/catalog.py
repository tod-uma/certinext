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

"""Catalog API: products and custom field definitions.

Provides the list of certificate products available to the account and
the custom fields that can be submitted with each product type.

The response models (:class:`Product`, :class:`ProductCategory`,
:class:`CustomField`) live in :mod:`certinext.models.catalog` and are
re-exported here for backward compatibility.
"""

from typing import Any

from ._log import get_logger
from .client import CertiNextClient, path_segment
from .exceptions import CertiNextAPIError  # noqa: F401 — referenced in Raises docstrings
from .models.catalog import LEGACY_EMSIGN_CODES, CustomField, Product, ProductCategory
from .models.domains import EMSIGN, UNKNOWN_CA

log = get_logger(__name__)

__all__ = ["CatalogAccessor", "CustomField", "Product", "ProductCategory"]

_PRODUCTS_BASE = "/api/certinext/v2/catalog/products"


class CatalogAccessor:
    """Accessor for the CertiNext Catalog API.

    Mounted on a session as ``session.catalog``. Provides methods to list
    available certificate products and retrieve custom field definitions.

    Use :meth:`list_products` to discover which product codes are enabled for
    your account before creating certificates.

    Example::

        sess = certinext.session(client_id="...", client_secret="...")
        for cat in sess.catalog.list_products():
            for p in cat.products:
                print(p.product_code, p.product_name, p.price)
    """

    def __init__(self, client: CertiNextClient) -> None:
        """
        Args:
            client: The underlying HTTP client used for all API calls.
        """
        self._client = client

    def list_products(self, *, group_number: str | None = None) -> list[ProductCategory]:
        """Return all certificate product categories available to the account.

        Args:
            group_number: Only products enabled for this group (a
                :attr:`~certinext.models.accounts.Group.group_number`), passed
                as the API's ``groupNumber`` param. The filter is real:
                probed in production 2026-11-19, different groups returned
                different product sets, some of them empty. An unknown group
                number also returns an empty list rather than an error, so an
                empty result does not prove the group exists.

        Returns:
            List of :class:`ProductCategory` objects, each containing a list
            of :class:`Product` objects.

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        params = {"groupNumber": group_number} if group_number is not None else None
        result = self._client.get(_PRODUCTS_BASE, params=params)
        raw: list[Any] = []
        if isinstance(result, list):
            raw = result
        elif isinstance(result, dict):
            products = result.get("products", [])
            raw = products if isinstance(products, list) else []
        return [ProductCategory.model_validate(item) for item in raw if isinstance(item, dict)]

    def ca_by_product_code(self) -> dict[str, str]:
        """Return a map of product code → CA name, from one catalog read.

        Use it to label orders by CA: join
        :attr:`~certinext.orders.OrderRecord.product_code` against it.
        ``OrderRecord.issuer_ca`` cannot do this, because emSign issues from
        *InCommon*-branded intermediates whose names never mention emSign.

        The join works for SSL.com orders placed with an InCommon product
        code: the vendor translates the code (sandbox: ``970`` → ``1011``
        and ``971`` → ``1012`` on 2026-11-09, ``955`` → ``1015`` on
        2026-11-10) and the orders report records the SSL.com code.

        Returns:
            ``{product_code: ca}`` with ``ca`` from :attr:`ProductCategory.ca`
            (:data:`~certinext.models.domains.UNKNOWN_CA` for an unmapped
            category). A code listed under categories of two different CAs
            maps to ``UNKNOWN_CA``, since category order cannot say which is
            right. A code in :data:`~certinext.models.catalog.LEGACY_EMSIGN_CODES`
            that the catalog no longer lists maps to ``EMSIGN`` (the vendor
            dropped the emSign category; existing orders keep those codes).

        Raises:
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        result: dict[str, str] = {}
        for cat in self.list_products():
            for p in cat.products:
                if not p.product_code:
                    continue
                seen = result.get(p.product_code)
                if seen is None:
                    result[p.product_code] = cat.ca
                elif seen != cat.ca:
                    log.warning("product_code_in_two_cas", product_code=p.product_code, cas=[seen, cat.ca])
                    result[p.product_code] = UNKNOWN_CA
        if result:  # an empty catalog stays empty, so callers can still refuse it
            for code in LEGACY_EMSIGN_CODES:
                result.setdefault(code, EMSIGN)
        return result

    def get_custom_fields(self, product_code: str) -> list[CustomField]:
        """Return the custom field definitions for a specific product.

        Args:
            product_code: The product code string (e.g. ``"842"`` for DV SSL).
                Use values from :attr:`Product.product_code`.

        Returns:
            List of :class:`CustomField` objects. May be empty if the product
            has no custom fields.

        Raises:
            ValueError: If ``product_code`` is not a single path segment.
            CertiNextAPIError: On a non-2xx API response. Provides ``.status_code`` and ``.body``.
        """
        result = self._client.get(f"{_PRODUCTS_BASE}/{path_segment(product_code)}/custom-fields")
        raw: list[Any] = []
        if isinstance(result, list):
            raw = result
        elif isinstance(result, dict):
            for val in result.values():
                if isinstance(val, list):
                    raw = val
                    break
        return [CustomField.model_validate(item) for item in raw if isinstance(item, dict)]
