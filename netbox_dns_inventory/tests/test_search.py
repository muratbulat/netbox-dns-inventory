"""Search index registration and the ``global_search`` setting."""

from netbox.search import SearchIndex
from utilities.testing import TestCase

from netbox_dns_inventory import search


class SearchIndexTest(TestCase):
    def test_enabled_returns_configuration_indexes_only_by_default(self) -> None:
        indexes = search.get_indexes(True)
        self.assertEqual(indexes, search.CONFIG_INDEXES)

    def test_record_indexes_are_opt_in(self) -> None:
        indexes = search.get_indexes(True, True)
        self.assertEqual(len(indexes), 5)
        for index in indexes:
            self.assertTrue(issubclass(index, SearchIndex))

    def test_disabled_returns_no_indexes(self) -> None:
        self.assertEqual(search.get_indexes(False), [])
        self.assertEqual(search.get_indexes(False, True), [])

    def test_module_level_indexes_follow_default_setting(self) -> None:
        self.assertEqual(search.indexes, search.CONFIG_INDEXES)

    def test_record_index_covers_data_and_target(self) -> None:
        names = [name for name, _weight in search.DNSRecordIndex.fields]
        self.assertEqual(names, ["rdata_text", "target_ci"])

    def test_sensitive_models_are_not_indexed(self) -> None:
        models = {index.model.__name__ for index in search.ALL_INDEXES}
        self.assertNotIn("DNSRecordChange", models)
        self.assertNotIn("SyncRun", models)
