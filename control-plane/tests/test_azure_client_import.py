"""The real Azure client factories must import with the pinned azure-mgmt-resource.

azure-mgmt-resource 26 no longer exports ``ResourceManagementClient`` from ``azure.mgmt.resource``; every
other test injects a fake client, so only constructing the real one catches that. Constructing it makes
no network call (DefaultAzureCredential and the client are lazy).
"""

from __future__ import annotations

from oplia_ctl.finops.inventory import _azure_resource_client
from oplia_ctl.lifecycle.sources import _azure_client

SUB = "00000000-0000-0000-0000-000000000000"


def test_inventory_azure_client_constructs():
    client = _azure_resource_client(SUB)
    assert hasattr(client.resources, "list") and hasattr(client.resources, "get_by_id")


def test_lifecycle_azure_client_constructs():
    client = _azure_client(SUB)
    assert hasattr(client.resources, "list")
