"""`request.tls_peer_cn`, `request.tls_peer_dns` and `proxy._utils.reload_client_crl()`.

A SIP core that serves TLS clients with mutual authentication (`tls.verify_client`)
needs to know who the peer is: the Common Name and the DNS subjectAltNames of the
client certificate that chained to `tls.client_ca`. The certificate revocation list
(`tls.client_crl`) is read again with `reload_client_crl()`.
"""

from siphon_sdk.mock_module import MockProxyUtils
from siphon_sdk.request import Request


def test_a_request_without_a_client_certificate_has_no_peer_identity():
    request = Request()

    assert request.tls_peer_cn is None
    assert request.tls_peer_dns == []


def test_the_peer_identity_is_what_the_request_was_built_with():
    request = Request(
        transport="tls",
        tls_peer_cn="mcptt-server",
        tls_peer_dns=["mcptt.mcx.test", "mcptt-server"],
    )

    assert request.tls_peer_cn == "mcptt-server"
    assert request.tls_peer_dns == ["mcptt.mcx.test", "mcptt-server"]


def test_the_names_of_the_certificate_cannot_be_changed_through_the_property():
    request = Request(tls_peer_dns=["a.example"])

    request.tls_peer_dns.append("b.example")

    assert request.tls_peer_dns == ["a.example"]


def test_reload_client_crl_counts_the_call_and_names_the_listeners_that_hold_the_list():
    utils = MockProxyUtils()

    assert utils.reload_client_crl() == 1
    utils._client_crl_listeners = 2
    assert utils.reload_client_crl() == 2
    assert utils.client_crl_reloads == 2
