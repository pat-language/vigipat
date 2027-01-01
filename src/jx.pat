"""Small helpers to build `Json` values."""

from std.json import Json, JsonNull, JsonBool, JsonInt, JsonStr, JsonArray, JsonObject

def jstrs(xs: list[str]) -> Json:
    """An array of strings.

    xs: the strings.
    returns: the array.
    """
    return JsonArray([JsonStr(x) for x in xs])

def jints(xs: list[int]) -> Json:
    """An array of integers.

    xs: the integers.
    returns: the array.
    """
    return JsonArray([JsonInt(x) for x in xs])

def jopt(s: str) -> Json:
    """A string, or null when it is empty.

    s: the string.
    returns: the value.
    """
    if s == "":
        return JsonNull
    return JsonStr(s)

def jopt_int(v: Option[int]) -> Json:
    """An integer, or null.

    v: the integer, if known.
    returns: the value.
    """
    match v:
        case Some(n):
            return JsonInt(n)
        case None:
            return JsonNull

def jstr_dict(d: dict[str, str]) -> Json:
    """An object of string members, in the dict's order.

    d: the members.
    returns: the object.
    """
    var o: dict[str, Json] = {}
    for k, v in d.items():
        o[k] = JsonStr(v)
    return JsonObject(move o)

def jstrs_dict(d: dict[str, list[str]]) -> Json:
    """An object whose members are arrays of strings.

    d: the members.
    returns: the object.
    """
    var o: dict[str, Json] = {}
    for k, v in d.items():
        o[k] = jstrs(v)
    return JsonObject(move o)
