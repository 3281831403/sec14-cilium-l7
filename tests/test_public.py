"""Public acceptance tests for Cilium-style L7 policy."""

from __future__ import annotations

import pytest

from ciliuml7 import (
    STAGES,
    authorize_request,
    compile_policy,
    compile_rules,
    profile,
    resolve_endpoints,
    run_request,
)


def rule(peers=None, ports=None):
    return {
        "peers": peers if peers is not None else [{"matchLabels": {"role": "client"}}],
        "ports": ports if ports is not None else [{"port": 8080, "protocol": "TCP", "http": [{"method": "GET", "path": "/api/*"}]}],
    }


def document(ingress=None, egress=None, deny=None, selector=None, name="web-l7"):
    return {
        "policy": {
            "name": name,
            "endpointSelector": {"matchLabels": {"app": "web"} if selector is None else selector},
            "ingress": [rule()] if ingress is None else ingress,
            "egress": [] if egress is None else egress,
            "deny": [] if deny is None else deny,
        }
    }


def inventory():
    return [
        {"id": 1, "labels": {"app": "web"}, "namespace": "prod"},
        {"id": 2, "labels": {"role": "client"}, "namespace": "prod"},
        {"id": 3, "labels": {"role": "other"}, "namespace": "prod"},
    ]


def request(direction="ingress", source=2, destination=1, port=8080, protocol="TCP", http="default", grpc=None):
    if http == "default":
        http = {"method": "GET", "path": "/api/x"} if grpc is None else None
    return {
        "direction": direction,
        "source": source,
        "destination": destination,
        "port": port,
        "protocol": protocol,
        "http": http,
        "grpc": grpc,
    }


def compiled(document_=None):
    parsed = compile_policy(document() if document_ is None else document_)
    return compile_rules(resolve_endpoints(parsed, inventory()))


def test_policy_vocabulary_and_parse_limits():
    front = profile()
    assert front["stages"] == list(STAGES)
    assert front["directions"] == ["ingress", "egress"]
    assert front["methods"] == ["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS"]
    assert front["max_rules"] == 8 and front["max_deny"] == 4
    parsed = compile_policy(document())
    assert parsed["state"] == "parsed" and parsed["stages"] == ["parse"]

    with pytest.raises(ValueError):
        compile_policy(document(ingress=[], egress=[]))
    with pytest.raises(ValueError):
        compile_policy(document(ingress=[rule() for _ in range(9)]))
    with pytest.raises(ValueError):
        compile_policy(document(name="Web-L7"))
    with pytest.raises(ValueError):
        compile_policy(document(selector={}))
    with pytest.raises(ValueError):
        compile_policy(document(ingress=[rule(ports=[{"port": 80, "protocol": "TCP"}, {"port": 80, "protocol": "TCP"}])]))
    with pytest.raises(ValueError):
        compile_policy(document(ingress=[rule(ports=[{"port": 53, "protocol": "UDP", "grpc": [{"service": "svc", "method": "Call"}]}])]))
    with pytest.raises(ValueError):
        compile_policy(document(ingress=[rule(ports=[{"port": 80, "protocol": "TCP", "http": [{"method": "get", "path": "/x"}]}])]))
    with pytest.raises(ValueError):
        compile_policy(document(ingress=[rule(ports=[{"port": 80, "protocol": "TCP", "http": [{"method": "GET", "path": "x"}]}])]))


def test_endpoint_resolution_fails_closed():
    resolved = resolve_endpoints(compile_policy(document()), inventory())
    assert resolved["state"] == "resolved" and resolved["stages"] == ["parse", "resolve"]
    assert resolved["targets"] == [1] and resolved["ingress"][0]["peers"] == [[2]]

    with pytest.raises(ValueError):
        resolve_endpoints(compile_policy(document(selector={"app": "api"})), inventory())
    ghost = [{"matchLabels": {"role": "ghost"}}]
    with pytest.raises(ValueError):
        resolve_endpoints(compile_policy(document(ingress=[rule(peers=ghost)])), inventory())
    with pytest.raises(ValueError):
        resolve_endpoints(compile_policy(document()), inventory() + [{"id": 1, "labels": {"app": "web"}, "namespace": "prod"}])
    with pytest.raises(ValueError):
        resolve_endpoints(compile_policy(document()), [{"id": index, "labels": {"app": "web"}, "namespace": "prod"} for index in range(1, 66)])


def test_http_and_grpc_authorization():
    allow = authorize_request(compiled(), request())
    assert allow["state"] == "allowed" and allow["allowed"] is True and allow["rule"] == 0
    assert allow["stages"] == list(STAGES)

    assert authorize_request(compiled(), request(http={"method": "GET", "path": "/other"}))["reason"] == "l7"
    assert authorize_request(compiled(), request(destination=3))["state"] == "skipped"
    assert authorize_request(compiled(), request(port=9090))["reason"] == "no_rule"

    grpc_doc = document(
        ingress=[rule(ports=[{"port": 50051, "protocol": "TCP", "grpc": [{"service": "pkg.Svc", "method": "Call"}]}])]
    )
    assert authorize_request(compiled(grpc_doc), request(port=50051, grpc={"service": "pkg.Svc", "method": "Call"}))["state"] == "allowed"
    assert authorize_request(compiled(grpc_doc), request(port=50051, grpc={"service": "pkg.Other", "method": "Call"}))["reason"] == "l7"


def test_deny_precedes_allow_and_http_matchers():
    deny = [{"direction": "ingress", "peers": [{"matchLabels": {"role": "client"}}], "ports": [{"port": 22, "protocol": "TCP"}]}]
    deny_doc = document(ingress=[rule(ports=[{"port": 22, "protocol": "TCP"}])], deny=deny)
    assert authorize_request(compiled(deny_doc), request(port=22, http=None))["reason"] == "deny_rule"

    egress = [rule(ports=[{"port": 22, "protocol": "TCP"}])]
    egress_doc = document(ingress=[], egress=egress, deny=deny)
    assert authorize_request(compiled(egress_doc), request(direction="egress", source=1, destination=2, port=22, http=None))["state"] == "allowed"

    hosted = document(
        ingress=[rule(ports=[{"port": 8080, "protocol": "TCP", "http": [{"method": "GET", "path": "/api/*", "host": "api.example.com"}]}])]
    )
    assert authorize_request(compiled(hosted), request(http={"method": "GET", "path": "/api/x", "host": "evil.example.com"}))["reason"] == "l7"
    assert authorize_request(compiled(hosted), request(http={"method": "GET", "path": "/api/x", "host": "api.example.com"}))["state"] == "allowed"
    assert authorize_request(compiled(hosted), request(http={"method": "GET", "path": "/apix", "host": "api.example.com"}))["reason"] == "l7"


def test_pipeline_reports_stage_on_refusal():
    allowed = run_request(document(), inventory(), request())
    assert allowed["state"] == "allowed" and allowed["stages"] == list(STAGES)
    denied = run_request(document(), inventory(), request(http={"method": "GET", "path": "/nope"}))
    assert denied["state"] == "denied" and denied["reason"] == "l7"

    malformed = run_request(document(ingress=[], egress=[]), inventory(), request())
    assert malformed["state"] == "rejected" and malformed["stage"] == "parse" and malformed["stages"] == ["parse"]
    unresolved = run_request(document(ingress=[rule(peers=[{"matchLabels": {"role": "ghost"}}])]), inventory(), request())
    assert unresolved["stage"] == "resolve" and unresolved["stages"] == ["parse", "resolve"]
    broken = run_request(document(), inventory(), request(direction="sideways"))
    assert broken["stage"] == "match" and broken["stages"] == list(STAGES[:4])