"""Secret reference policy and secret-like configuration keys (security hardening, ADR-0008)."""

import tempfile
from pathlib import Path

from django.core.exceptions import ValidationError
from django.test import SimpleTestCase, override_settings

from netbox_dns_inventory.validators import (
    MAX_CONFIG_DEPTH,
    validate_non_secret_config,
    validate_secret_ref,
)


def plugin_config(**values: object) -> dict[str, dict[str, object]]:
    return {"netbox_dns_inventory": dict(values)}


class SecretRefPolicyTest(SimpleTestCase):
    def test_env_refs_need_the_default_prefix(self) -> None:
        validate_secret_ref("env:DNSINV_TSIG")
        for value in ("env:DJANGO_SECRET_KEY", "env:SECRET_KEY", "env:PATH", "env:DNSINV"):
            with self.subTest(value=value), self.assertRaises(ValidationError) as ctx:
                validate_secret_ref(value)
            self.assertEqual(ctx.exception.code, "secret_ref_not_permitted")

    @override_settings(PLUGINS_CONFIG=plugin_config(secret_env_prefix="LAB_"))  # noqa: S106
    def test_prefix_is_configurable(self) -> None:
        validate_secret_ref("env:LAB_ONE")
        with self.assertRaises(ValidationError):
            validate_secret_ref("env:DNSINV_ONE")

    @override_settings(PLUGINS_CONFIG=plugin_config(secret_env_prefix=""))
    def test_empty_prefix_denies_everything(self) -> None:
        with self.assertRaises(ValidationError):
            validate_secret_ref("env:DNSINV_ONE")

    def test_files_are_denied_by_default(self) -> None:
        with self.assertRaises(ValidationError):
            validate_secret_ref("file:/run/secrets/dns")
        with self.assertRaises(ValidationError):
            validate_secret_ref("file:/etc/passwd")

    def test_files_inside_configured_directories(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            (base / "nested").mkdir()
            with override_settings(PLUGINS_CONFIG=plugin_config(secret_dirs=[str(base)])):
                validate_secret_ref(f"file:{base}/key")
                validate_secret_ref(f"file:{base}/nested/key")
                for value in (f"file:{base}", f"file:{base}/../etc/passwd", "file:/etc/passwd"):
                    with self.subTest(value=value), self.assertRaises(ValidationError):
                        validate_secret_ref(value)

    def test_symlink_escaping_the_directory_is_denied(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp).resolve()
            (base / "secrets").mkdir()
            (base / "outside").write_text("x")
            (base / "secrets" / "link").symlink_to(base / "outside")
            config = plugin_config(secret_dirs=[str(base / "secrets")])
            with override_settings(PLUGINS_CONFIG=config), self.assertRaises(ValidationError):
                validate_secret_ref(f"file:{base}/secrets/link")


class ConfigKeyTest(SimpleTestCase):
    def test_extended_secret_key_names_are_rejected(self) -> None:
        for key in (
            "tsig_key",
            "key",
            "pwd",
            "passphrase",
            "auth",
            "bearer",
            "psk",
            "keytab",
            "ssh_key",
            "winrm_password",
            "api-key",
        ):
            with self.subTest(key=key), self.assertRaises(ValidationError):
                validate_non_secret_config({key: "x"})

    def test_harmless_key_names_are_accepted(self) -> None:
        validate_non_secret_config(
            {"tsig_key_name": "key.example.test.", "tsig_algorithm": "hmac-sha256", "keyspace": 1, "monkey": True}
        )

    def test_base64_key_material_under_suspicious_keys_is_rejected(self) -> None:
        material = "HiLJRHdf0rMVIBPg4PcVjsiJi6Ice2tJ6IGyUuddntg="  # 32 random-looking bytes, not a real key
        with self.assertRaises(ValidationError):
            validate_non_secret_config({"hmac_value": material})
        with self.assertRaises(ValidationError):
            validate_non_secret_config({"nested": [{"signature": material}]})
        validate_non_secret_config({"description": material})  # not a suspicious key name
        validate_non_secret_config({"hmac_value": "short"})

    def test_depth_is_bounded(self) -> None:
        deep: dict[str, object] = {"leaf": 1}
        for _ in range(MAX_CONFIG_DEPTH + 2):
            deep = {"a": deep}
        with self.assertRaises(ValidationError) as ctx:
            validate_non_secret_config(deep)
        self.assertEqual(ctx.exception.code, "config_too_deep")
        shallow: dict[str, object] = {"leaf": 1}
        for _ in range(MAX_CONFIG_DEPTH - 1):
            shallow = {"a": shallow}
        validate_non_secret_config(shallow)
