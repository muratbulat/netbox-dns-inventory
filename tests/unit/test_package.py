from netbox_dns_inventory import normalize


def test_normalize_package_imports_without_netbox() -> None:
    assert normalize.__name__ == "netbox_dns_inventory.normalize"
