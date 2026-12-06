"""Cilium-style L7 policy: selection, rule compilation and request verdict."""

from __future__ import annotations

ERROR = "invalid l7 policy"
STAGES = ("parse", "resolve", "compile", "match", "verdict")
DIRECTIONS = ("ingress", "egress")
PROTOCOLS = ("TCP", "UDP")
METHODS = ("GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS")
MAX_RULES = 8
MAX_PEERS = 4
MAX_PORTS = 8
MAX_L7 = 8
MAX_DENY = 4
MAX_LABELS = 4
IDENT = "abcdefghijklmnopqrstuvwxyz0123456789-"


def _fail():
    raise ValueError(ERROR)


def _text(value, limit):
    if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= limit:
        _fail()
    return value


def _name(value, limit=63):
    text = _text(value, limit)
    if text[0] not in IDENT or text[-1] not in IDENT:
        _fail()
    if any(char not in IDENT for char in text):
        _fail()
    return text


def _ident(value):
    text = _text(value, 32)
    if not text[0].islower() or any(char not in "abcdefghijklmnopqrstuvwxyz0123456789_" for char in text):
        _fail()
    return text


def _mapping(value, keys):
    if not isinstance(value, dict) or set(value) != set(keys):
        _fail()
    return value


def _items(value, low, high):
    if not isinstance(value, list) or not low <= len(value) <= high:
        _fail()
    return value


def _labels(value):
    if not isinstance(value, dict) or not 1 <= len(value) <= MAX_LABELS:
        _fail()
    for key, item in value.items():
        _name(key)
        _text(item, 48)
    return dict(value)


def _host(value):
    text = _text(value, 128)
    parts = text.split(".")
    if not 1 <= len(parts) <= 8 or any(not part for part in parts):
        _fail()
    for part in parts:
        _name(part)
    return text


def _selector(raw):
    return _labels(_mapping(raw, ("matchLabels",))["matchLabels"])


def _port(value):
    if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= 65535:
        _fail()
    return value


def _http_rule(raw):
    if not isinstance(raw, dict) or not {"method", "path"} <= set(raw) <= {"method", "path", "host"}:
        _fail()
    method = raw["method"]
    if method not in METHODS:
        _fail()
    path = _text(raw["path"], 128)
    if not path.startswith("/") or path == "/":
        _fail()
    wildcard = path.endswith("*")
    base = path[:-1] if wildcard else path
    if "*" in base or "//" in base:
        _fail()
    host = ""
    if "host" in raw:
        host = _host(raw["host"])
    return {"method": method, "path": path, "base": base, "wildcard": wildcard, "host": host}


def _grpc_rule(raw):
    _mapping(raw, ("service", "method"))
    service = _text(raw["service"], 64)
    if service != "*" and not _grpc_name(service):
        _fail()
    method = _text(raw["method"], 64)
    if not _grpc_name(method):
        _fail()
    return {"service": service, "method": method}


def _grpc_name(value):
    if not value[0].isalpha() or not value[0].isascii():
        return False
    return all(char.isalnum() and char.isascii() or char in "._" for char in value)


def _port_rule(raw):
    if not isinstance(raw, dict) or not {"port", "protocol"} <= set(raw) <= {"port", "protocol", "http", "grpc"}:
        _fail()
    port = _port(raw["port"])
    protocol = raw["protocol"]
    if protocol not in PROTOCOLS:
        _fail()
    http = None
    grpc = None
    if "http" in raw:
        http = [_http_rule(item) for item in _items(raw["http"], 1, MAX_L7)]
    if "grpc" in raw:
        grpc = [_grpc_rule(item) for item in _items(raw["grpc"], 1, MAX_L7)]
    if http is not None and grpc is not None:
        _fail()
    if (http is not None or grpc is not None) and protocol != "TCP":
        _fail()
    return {"port": port, "protocol": protocol, "http": http, "grpc": grpc}


def _unique_ports(ports):
    """Reject repeated (port, protocol) combinations inside one rule."""
    seen = set()
    for entry in ports:
        key = (entry["port"], entry["protocol"])
        if key in seen:
            _fail()
        seen.add(key)
    return ports


def _allow_rule(raw):
    _mapping(raw, ("peers", "ports"))
    peers = [_selector(item) for item in _items(raw["peers"], 1, MAX_PEERS)]
    ports = _unique_ports([_port_rule(item) for item in _items(raw["ports"], 1, MAX_PORTS)])
    return {"peers": peers, "ports": ports}


def _deny_rule(raw):
    _mapping(raw, ("direction", "peers", "ports"))
    if raw["direction"] not in DIRECTIONS:
        _fail()
    peers = [_selector(item) for item in _items(raw["peers"], 1, MAX_PEERS)]
    ports = []
    for item in _items(raw["ports"], 1, MAX_PORTS):
        _mapping(item, ("port", "protocol"))
        if item["protocol"] not in PROTOCOLS:
            _fail()
        ports.append({"port": _port(item["port"]), "protocol": item["protocol"]})
    return {"direction": raw["direction"], "peers": peers, "ports": _unique_ports(ports)}


def profile():
    """Report the policy vocabulary and rule budgets."""
    return {
        "stages": list(STAGES),
        "directions": list(DIRECTIONS),
        "protocols": list(PROTOCOLS),
        "methods": list(METHODS),
        "max_rules": MAX_RULES,
        "max_peers": MAX_PEERS,
        "max_ports": MAX_PORTS,
        "max_deny": MAX_DENY,
    }


def compile_policy(document):
    """Parse one policy document and validate every selector and rule."""
    if not isinstance(document, dict) or set(document) != {"policy"}:
        _fail()
    raw = document["policy"]
    _mapping(raw, ("name", "endpointSelector", "ingress", "egress", "deny"))
    name = _name(raw["name"])
    selector = _selector(raw["endpointSelector"])
    ingress = [_allow_rule(item) for item in _items(raw["ingress"], 0, MAX_RULES)]
    egress = [_allow_rule(item) for item in _items(raw["egress"], 0, MAX_RULES)]
    deny = [_deny_rule(item) for item in _items(raw["deny"], 0, MAX_DENY)]
    if not 1 <= len(ingress) + len(egress) <= MAX_RULES:
        _fail()
    return {
        "state": "parsed",
        "stage": "parse",
        "stages": list(STAGES[:1]),
        "name": name,
        "selector": selector,
        "ingress": ingress,
        "egress": egress,
        "deny": deny,
    }


def _endpoint(raw):
    _mapping(raw, ("id", "labels", "namespace"))
    ident = raw["id"]
    if not isinstance(ident, int) or isinstance(ident, bool) or not 1 <= ident <= 65535:
        _fail()
    return {"id": ident, "labels": _labels(raw["labels"]), "namespace": _name(raw["namespace"])}


def _matches(selector, labels):
    for key, value in selector.items():
        if labels.get(key) != value:
            return False
    return True


def resolve_endpoints(parsed, inventory):
    """Resolve target and peer selectors against the endpoint inventory."""
    if parsed.get("state") != "parsed":
        return parsed
    endpoints = [_endpoint(item) for item in _items(inventory, 1, 64)]
    ids = [item["id"] for item in endpoints]
    if len(set(ids)) != len(ids):
        _fail()
    targets = sorted(
        item["id"] for item in endpoints if _matches(parsed["selector"], item["labels"])
    )
    if not targets:
        _fail()

    def freeze(rule):
        peers = []
        for selector in rule["peers"]:
            matched = sorted(
                item["id"] for item in endpoints if _matches(selector, item["labels"])
            )
            if not matched:
                _fail()
            peers.append(matched)
        return {"peers": peers, "ports": rule["ports"]}

    resolved = [
        [freeze(rule) for rule in parsed[direction]]
        for direction in ("ingress", "egress")
    ]
    deny = [
        {"direction": rule["direction"], **freeze(rule)} for rule in parsed["deny"]
    ]
    return {
        "state": "resolved",
        "stage": "resolve",
        "stages": list(STAGES[:2]),
        "name": parsed["name"],
        "targets": targets,
        "ingress": resolved[0],
        "egress": resolved[1],
        "deny": deny,
    }


def _flatten(peers):
    seen = []
    for group in peers:
        for ident in group:
            if ident not in seen:
                seen.append(ident)
    return seen


def compile_rules(resolved):
    """Freeze peer identities and ports into a matchable rule set."""
    if resolved.get("state") != "resolved":
        return resolved
    state = dict(resolved)
    state["state"] = "compiled"
    state["stage"] = "compile"
    state["stages"] = list(STAGES[:3])
    state["peers"] = {
        "ingress": [_flatten(rule["peers"]) for rule in resolved["ingress"]],
        "egress": [_flatten(rule["peers"]) for rule in resolved["egress"]],
    }
    return state


def _port_match(entries, port, protocol):
    for entry in entries:
        if entry["port"] == port and entry["protocol"] == protocol:
            return entry
    return None


def _http_match(rules, request):
    method = request.get("method")
    path = request.get("path")
    host = request.get("host", "")
    if method not in METHODS or not isinstance(path, str) or not path.startswith("/"):
        _fail()
    if not isinstance(host, str):
        _fail()
    host = host.lower()
    for rule in rules:
        if rule["method"] != method:
            continue
        if rule["host"] and rule["host"] != host:
            continue
        if rule["wildcard"]:
            if path.startswith(rule["base"]):
                return True
        elif path == rule["path"]:
            return True
    return False


def _grpc_match(rules, request):
    service = request.get("service")
    method = request.get("method")
    if not isinstance(service, str) or not isinstance(method, str):
        _fail()
    for rule in rules:
        if rule["method"] != method:
            continue
        if rule["service"] != "*" and rule["service"] != service:
            continue
        return True
    return False


def _l7_match(entry, request):
    if entry["http"] is not None:
        if not isinstance(request["http"], dict):
            _fail()
        if request["grpc"] is not None:
            _fail()
        return _http_match(entry["http"], request["http"])
    if entry["grpc"] is not None:
        if not isinstance(request["grpc"], dict):
            _fail()
        if request["http"] is not None:
            _fail()
        return _grpc_match(entry["grpc"], request["grpc"])
    if request["http"] is not None or request["grpc"] is not None:
        _fail()
    return True


def _normalize(raw):
    _mapping(
        raw,
        ("direction", "source", "destination", "port", "protocol", "http", "grpc"),
    )
    if raw["direction"] not in DIRECTIONS:
        _fail()
    if raw["protocol"] not in PROTOCOLS:
        _fail()
    port = _port(raw["port"])
    for key in ("source", "destination"):
        ident = raw[key]
        if not isinstance(ident, int) or isinstance(ident, bool) or not 1 <= ident <= 65535:
            _fail()
    http = raw["http"]
    grpc = raw["grpc"]
    if http is not None and not isinstance(http, dict):
        _fail()
    if grpc is not None and not isinstance(grpc, dict):
        _fail()
    if http is not None and grpc is not None:
        _fail()
    return {
        "direction": raw["direction"],
        "source": raw["source"],
        "destination": raw["destination"],
        "port": port,
        "protocol": raw["protocol"],
        "http": http,
        "grpc": grpc,
    }


def _denied(compiled, reason):
    return {
        "state": "denied",
        "stage": "verdict",
        "stages": list(STAGES),
        "allowed": False,
        "reason": reason,
        "rule": -1,
        "port": None,
        "direction": "",
    }


def authorize_request(compiled, request):
    """Authorize one L7 request against deny rules and the first allow rule."""
    if compiled.get("state") != "compiled":
        return compiled
    req = _normalize(request)
    direction = req["direction"]
    if direction == "ingress":
        target, peer = req["destination"], req["source"]
    else:
        target, peer = req["source"], req["destination"]
    if target not in compiled["targets"]:
        return {
            "state": "skipped",
            "stage": "match",
            "stages": list(STAGES[:4]),
            "allowed": False,
            "reason": "not_selected",
            "rule": -1,
            "port": None,
            "direction": direction,
        }
    for rule in compiled["deny"]:
        if rule["direction"] != direction:
            continue
        if peer not in _flatten(rule["peers"]):
            continue
        if _port_match(rule["ports"], req["port"], req["protocol"]) is None:
            continue
        return _denied(compiled, "deny_rule")
    for index, rule in enumerate(compiled[direction]):
        if peer not in compiled["peers"][direction][index]:
            continue
        entry = _port_match(rule["ports"], req["port"], req["protocol"])
        if entry is None:
            continue
        if not _l7_match(entry, req):
            return _denied(compiled, "l7")
        return {
            "state": "allowed",
            "stage": "verdict",
            "stages": list(STAGES),
            "allowed": True,
            "reason": "allow",
            "rule": index,
            "port": req["port"],
            "direction": direction,
        }
    return _denied(compiled, "no_rule")


def _rejected(stage, reason):
    return {
        "state": "rejected",
        "stage": stage,
        "stages": list(STAGES[: STAGES.index(stage) + 1]),
        "allowed": False,
        "reason": reason,
        "rule": -1,
        "port": None,
        "direction": "",
    }


def run_request(document, inventory, request):
    """Drive parse, resolve, compile, match and verdict for one request."""
    try:
        parsed = compile_policy(document)
    except ValueError:
        return _rejected("parse", "malformed_policy")
    try:
        resolved = resolve_endpoints(parsed, inventory)
    except ValueError:
        return _rejected("resolve", "unresolved_selector")
    try:
        compiled = compile_rules(resolved)
    except ValueError:
        return _rejected("compile", "malformed_rules")
    try:
        return authorize_request(compiled, request)
    except ValueError:
        return _rejected("match", "malformed_request")