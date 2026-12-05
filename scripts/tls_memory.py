"""Exercise actual libssl handshakes over a connected in-memory BIO pair.

Internal worker. Run in a fresh subprocess so OpenSSL loads exactly one config.
"""
import ctypes as C
import ctypes.util
import json
import sys
from contextlib import ExitStack

P, I, L, U, S, Z = C.c_void_p, C.c_int, C.c_long, C.c_ulong, C.c_char_p, C.c_size_t
OPENSSL_INIT_LOAD_CONFIG = 0x40
SET_GROUPS, SET_MIN_PROTO, SET_MAX_PROTO = 92, 123, 124
SSL_VERIFY_PEER, PEM, WANT_READ, WANT_WRITE = 1, 1, 2, 3


def run(profile, cert, key, cases):
    library = ctypes.util.find_library("ssl")
    if not library:
        raise RuntimeError("OpenSSL libssl shared library not found")
    lib = C.CDLL(library)

    def api(name, result, *arguments):
        f = getattr(lib, name)
        f.restype, f.argtypes = result, arguments
        return f

    init = api("OPENSSL_init_ssl", I, U, P)
    version = api("OpenSSL_version", S, I)
    clear = api("ERR_clear_error", None)
    get_error = api("ERR_get_error", U)
    reason = api("ERR_reason_error_string", S, U)
    if init(OPENSSL_INIT_LOAD_CONFIG, None) != 1:
        raise RuntimeError("could not initialize libssl with supplied config")

    def errors():
        results = []
        while err := get_error():
            results.append((reason(err) or b"unknown libssl error").decode())
        return results

    def must(value, what):
        if not value or value < 0:
            raise RuntimeError(f"{what}: {errors()}")
        return value

    new_ctx = api("SSL_CTX_new", P, P)
    free_ctx = api("SSL_CTX_free", None, P)
    server_method = api("TLS_server_method", P)
    client_method = api("TLS_client_method", P)
    apply_profile = api("SSL_CTX_config", I, P, S)
    load_cert = api("SSL_CTX_use_certificate_chain_file", I, P, S)
    load_key = api("SSL_CTX_use_PrivateKey_file", I, P, S, I)
    check_key = api("SSL_CTX_check_private_key", I, P)
    trust = api("SSL_CTX_load_verify_locations", I, P, S, S)
    verify_peer = api("SSL_CTX_set_verify", None, P, I, P)
    ctrl = api("SSL_CTX_ctrl", L, P, I, L, P)
    new_ssl = api("SSL_new", P, P)
    free_ssl = api("SSL_free", None, P)
    host_check = api("SSL_set1_host", I, P, S)
    connect_state = api("SSL_set_connect_state", None, P)
    accept_state = api("SSL_set_accept_state", None, P)
    bio_pair = api("BIO_new_bio_pair", I, C.POINTER(P), Z, C.POINTER(P), Z)
    set_bio = api("SSL_set_bio", None, P, P, P)
    handshake = api("SSL_do_handshake", I, P)
    status = api("SSL_get_error", I, P, I)
    group = api("SSL_get0_group_name", S, P)
    tls = api("SSL_get_version", S, P)
    auth = api("SSL_get_verify_result", L, P)

    def perform(case, server_ctx):
        with ExitStack() as resources:
            client_ctx = must(new_ctx(client_method()), "create client context")
            resources.callback(free_ctx, client_ctx)
            group_list = C.create_string_buffer(case["offered"].encode())
            must(ctrl(client_ctx, SET_GROUPS, 0, C.cast(group_list, P)), "set peer groups")
            protocol = 0x0304 if case["tls"] == "TLSv1.3" else 0x0303
            must(ctrl(client_ctx, SET_MIN_PROTO, protocol, None), "set peer TLS minimum")
            must(ctrl(client_ctx, SET_MAX_PROTO, protocol, None), "set peer TLS maximum")
            must(trust(client_ctx, cert.encode(), None), "trust only the ephemeral test certificate")
            verify_peer(client_ctx, SSL_VERIFY_PEER, None)
            client = must(new_ssl(client_ctx), "create client")
            resources.callback(free_ssl, client)
            server = must(new_ssl(server_ctx), "create server")
            resources.callback(free_ssl, server)
            must(host_check(client, case["hostname"].encode()), "configure hostname verification")
            connect_state(client)
            accept_state(server)
            a, b = P(), P()
            must(bio_pair(C.byref(a), 0, C.byref(b), 0), "create connected memory BIOs")
            set_bio(client, a, a)  # SSL owns each BIO after this call.
            set_bio(server, b, b)
            completed = set()
            for _ in range(128):
                for side, peer in (("client", client), ("server", server)):
                    if side in completed:
                        continue
                    clear()
                    ret = handshake(peer)
                    if ret == 1:
                        completed.add(side)
                    elif status(peer, ret) not in (WANT_READ, WANT_WRITE):
                        return {"result": "rejected", "side": side, "reasons": errors(),
                                "verify_code": auth(client) if side == "client" else None}
                if len(completed) == 2:
                    return {"result": "connected", "tls": tls(client).decode(),
                            "negotiated": (group(client) or b"").decode(), "verify_code": auth(client)}
            raise RuntimeError("handshake did not finish")

    with ExitStack() as resources:
        server_ctx = must(new_ctx(server_method()), "create server context")
        resources.callback(free_ctx, server_ctx)
        must(apply_profile(server_ctx, profile.encode()), "load named SSL profile")
        must(load_cert(server_ctx, cert.encode()), "load ephemeral test certificate")
        must(load_key(server_ctx, key.encode(), PEM), "load ephemeral test key")
        must(check_key(server_ctx), "check ephemeral key/cert pairing")
        return {"libssl": version(0).decode(), "observations": [perform(c, server_ctx) for c in cases]}


if __name__ == "__main__":
    print(json.dumps(run(*sys.argv[1:4], json.load(sys.stdin))))
