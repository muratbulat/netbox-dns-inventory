"""Build CLIXML (the PowerShell remoting object format) from plain Python data and read it with pypsrp.

The encoding of a value in the fixture files (JSON):

* string, integer, boolean, ``null``: ``S``, ``I32`` (``I64`` above 32 bits), ``B``, ``Nil``
* ``{"@ts": "PT1H"}`` TimeSpan, ``{"@dt": "2026-12-01T10:00:00.0000000Z"}`` DateTime
* ``{"@tostring": "192.0.2.10", "@types": [...]}`` an object that PowerShell renders as text (IPAddress, enums)
* ``{"@types": [...], "Name": value, ...}`` an object with adapted properties (CIM instances)
* ``{"@list": [...]}`` an array
"""

from __future__ import annotations

import itertools
from typing import Any
from xml.etree import ElementTree as ET  # nosec B405 - builds and reads test data only

from pypsrp.serializer import Serializer

_ids = itertools.count()


def _text(parent: ET.Element, tag: str, text: str, attrs: dict[str, str]) -> None:
    el = ET.SubElement(parent, tag, attrs)
    el.text = text


def _types(parent: ET.Element, types: list[str]) -> None:
    tn = ET.SubElement(parent, "TN", RefId=str(next(_ids)))
    for t in types:
        _text(tn, "T", t, {})


def encode(parent: ET.Element, value: Any, name: str | None = None) -> None:
    attrs = {"N": name} if name else {}
    if value is None:
        ET.SubElement(parent, "Nil", attrs)
    elif isinstance(value, bool):
        _text(parent, "B", "true" if value else "false", attrs)
    elif isinstance(value, int):
        _text(parent, "I32" if abs(value) < 2**31 else "I64", str(value), attrs)
    elif isinstance(value, str):
        _text(parent, "S", value, attrs)
    elif "@ts" in value:
        _text(parent, "TS", value["@ts"], attrs)
    elif "@dt" in value:
        _text(parent, "DT", value["@dt"], attrs)
    elif "@list" in value:
        obj = ET.SubElement(parent, "Obj", {"RefId": str(next(_ids)), **attrs})
        _types(obj, ["System.String[]", "System.Array", "System.Object"])
        lst = ET.SubElement(obj, "LST")
        for item in value["@list"]:
            encode(lst, item)
    else:
        obj = ET.SubElement(parent, "Obj", {"RefId": str(next(_ids)), **attrs})
        types = list(value.get("@types", []))
        _types(obj, [*types, "System.Object"] if "System.Object" not in types else types)
        if "@tostring" in value:
            _text(obj, "ToString", value["@tostring"], {})
        props = ET.SubElement(obj, "Props")
        for key, item in value.items():
            if not key.startswith("@"):
                encode(props, item, key)


def to_clixml(value: dict[str, Any]) -> str:
    holder = ET.Element("holder")
    encode(holder, value)
    return ET.tostring(holder[0], encoding="unicode")


def deserialize(value: dict[str, Any]) -> Any:
    """The object pypsrp would hand to the caller for ``value`` (a ``GenericComplexObject`` for dictionaries)."""
    holder = ET.Element("holder")
    encode(holder, value)
    return Serializer().deserialize(holder[0])
