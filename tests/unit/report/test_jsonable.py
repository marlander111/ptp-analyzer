"""Free-form values (``Finding.data``) become JSON values: controlled, total and never NaN."""

import json
import math
from enum import IntEnum, StrEnum

from hypothesis import given, settings
from hypothesis import strategies as st

from ptp_analyzer.report.jsonable import MAX_DEPTH, JsonValue, to_json


class Number(IntEnum):
    ONE = 1


class Word(StrEnum):
    X = "x"


class Opaque:
    def __str__(self) -> str:
        return "opaque"


def test_scalars_pass_through() -> None:
    assert [to_json(value) for value in (None, True, False, 0, -5, 2.5, "a\x00b")] == [
        None,
        True,
        False,
        0,
        -5,
        2.5,
        "a\x00b",
    ]


def test_scalar_types_are_kept() -> None:
    assert to_json(True) is True
    assert to_json(False) is False
    assert type(to_json(7)) is int
    assert type(to_json(2.5)) is float


def test_non_finite_floats_become_null() -> None:
    assert [to_json(value) for value in (math.nan, math.inf, -math.inf)] == [None, None, None]


def test_enums_become_their_value() -> None:
    assert to_json(Number.ONE) == 1
    assert type(to_json(Number.ONE)) is int
    assert to_json(Word.X) == "x"
    assert type(to_json(Word.X)) is str


def test_bytes_become_hex() -> None:
    assert to_json(b"\x00\xff") == "00ff"
    assert to_json(bytearray(b"\x01")) == "01"
    assert to_json(memoryview(b"\x02")) == "02"


def test_containers() -> None:
    assert to_json((1, [2, (3,)])) == [1, [2, [3]]]
    assert to_json({1: "a", Word.X: b"\x01"}) == {"1": "a", "x": "01"}
    assert to_json(frozenset({3, 1, 2})) == [1, 2, 3]
    assert to_json({"b", "a"}) == ["a", "b"]


def test_mixed_sets_sort_deterministically() -> None:
    assert to_json({1, "1"}) == to_json({"1", 1})


def test_unknown_objects_become_text() -> None:
    assert to_json(Opaque()) == "opaque"
    assert to_json({"value": Opaque()}) == {"value": "opaque"}


def test_nesting_is_bounded() -> None:
    deep: list[object] = []
    current = deep
    for _ in range(MAX_DEPTH * 10):
        inner: list[object] = []
        current.append(inner)
        current = inner
    result = to_json(deep)
    depth = 0
    node: JsonValue = result
    while isinstance(node, list) and node:
        node = node[0]
        depth += 1
    assert isinstance(node, str)
    assert depth == MAX_DEPTH


def _depth(node: JsonValue) -> tuple[int, JsonValue]:
    depth = 0
    while True:
        if isinstance(node, dict) and node:
            node = next(iter(node.values()))
        elif isinstance(node, list) and node:
            node = node[0]
        else:
            return depth, node
        depth += 1


def test_nested_mappings_are_bounded() -> None:
    deep: dict[str, object] = {}
    current = deep
    for _ in range(MAX_DEPTH * 10):
        inner: dict[str, object] = {}
        current["k"] = inner
        current = inner
    depth, leaf = _depth(to_json(deep))
    assert (depth, isinstance(leaf, str)) == (MAX_DEPTH, True)


def test_nested_sets_are_bounded() -> None:
    deep: object = frozenset()
    for _ in range(MAX_DEPTH * 10):
        deep = frozenset({deep})
    depth, leaf = _depth(to_json(deep))
    assert (depth, isinstance(leaf, str)) == (MAX_DEPTH, True)


def test_depth_limit_counts_from_the_top() -> None:
    nested: object = "leaf"
    for _ in range(MAX_DEPTH):
        nested = {"k": nested}
    assert _depth(to_json(nested)) == (MAX_DEPTH, "leaf")
    assert _depth(to_json({"k": nested}))[1] != "leaf"


_LEAVES = st.one_of(
    st.none(),
    st.booleans(),
    st.integers(),
    st.floats(),
    st.text(),
    st.binary(max_size=8),
    st.just(Number.ONE),
    st.just(Word.X),
    st.builds(Opaque),
)
_TREES = st.recursive(
    _LEAVES,
    lambda children: st.one_of(
        st.lists(children, max_size=4),
        st.tuples(children, children),
        st.frozensets(st.integers() | st.text(max_size=4), max_size=4),
        st.dictionaries(st.text(max_size=4) | st.integers(), children, max_size=4),
    ),
    max_leaves=25,
)


@settings(max_examples=300, deadline=None)
@given(st.dictionaries(st.text(max_size=8), _TREES, max_size=6))
def test_any_data_serialises_strictly(data: dict[str, object]) -> None:
    text = json.dumps(to_json(data), allow_nan=False)
    assert isinstance(json.loads(text), dict)
