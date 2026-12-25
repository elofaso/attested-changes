import pytest

from attested_changes import Check, CheckStatus, Predicate, compile_select, evaluate

OUTPUT = {
    "n": 1,
    "f": 1.0,
    "t": True,
    "s": "1",
    "null": None,
    "empty": [],
    "name": "demo-host",
    "items": [{"port": 443}, {"port": 22}],
    "map": {},
}


def check(select, op, value=None) -> Check:
    return Check("c", "read", {}, select, Predicate(op, value))


@pytest.mark.parametrize(
    "select, op, value, status",
    [
        ("n", "equals", 1, "pass"),
        ("n", "equals", 1.0, "fail"),
        ("n", "equals", True, "fail"),
        ("n", "equals", "1", "fail"),
        ("f", "equals", 1.0, "pass"),
        ("f", "equals", 1, "fail"),
        ("t", "equals", True, "pass"),
        ("t", "equals", 1, "fail"),
        ("s", "equals", "1", "pass"),
        ("s", "equals", 1, "fail"),
        ("items[0]", "equals", {"port": 443}, "pass"),
        ("items", "contains", {"port": 22}, "pass"),
        ("items", "contains", {"port": 22.0}, "fail"),
        ("items", "contains", {"port": 80}, "fail"),
        ("name", "contains", "demo", "pass"),
        ("name", "contains", "prod", "fail"),
        ("s", "contains", 1, "fail"),
        ("n", "contains", 1, "fail"),
        ("items[0]", "contains", "port", "fail"),
        ("null", "contains", None, "fail"),
        ("items", "count", 2, "pass"),
        ("items", "count", 1, "fail"),
        ("empty", "count", 0, "pass"),
        ("null", "count", 0, "fail"),
        ("map", "count", 0, "fail"),
        ("name", "count", 9, "fail"),
        ("null", "absent", None, "pass"),
        ("empty", "absent", None, "pass"),
        ("map", "absent", None, "fail"),
        ("n", "absent", None, "fail"),
        # A misspelled path selects null, which these two predicates accept...
        ("itmes", "absent", None, "pass"),
        ("itmes", "equals", None, "pass"),
        # ...and a filtered count does not.
        ("itmes[?port == `80`]", "count", 0, "fail"),
        ("items[?port == `80`]", "count", 0, "pass"),
        ("length(n)", "equals", 1, "error"),
        ("no_such_function(@)", "absent", None, "error"),
        ("to_number('nan')", "absent", None, "error"),
        ("items[", "absent", None, "error"),
        ("&n", "absent", None, "error"),
    ],
)
def test_predicates(select, op, value, status):
    result = evaluate(check(select, op, value), OUTPUT)
    assert result.status is CheckStatus(status)
    assert (result.digest is None) is (status == "error")


def test_output_that_is_not_json_is_an_error():
    assert evaluate(check("a", "absent"), {"a": (1,)}).status is CheckStatus.ERROR


@pytest.mark.parametrize("select", ["length(secret)", "secret"])
def test_message_never_quotes_the_output(select):
    result = evaluate(check(select, "equals", 1), {"secret": 987654321})
    assert "987654321" not in result.message


def test_compile_select():
    compile_select("a.b[0]")
    with pytest.raises(ValueError):
        compile_select("a[")
