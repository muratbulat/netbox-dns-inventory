"""GraphQL schema entry point; NetBox loads ``graphql.schema`` when it assembles the schema."""

from .query import DNSInventoryQuery

__all__ = ("DNSInventoryQuery", "schema")

schema = [DNSInventoryQuery]
