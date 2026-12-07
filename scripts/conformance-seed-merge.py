#!/usr/bin/env python3
"""Merge the pinned contract's logout seed fixture into the base conformance seed.

The Go seed loader accepts exactly one seed document and rejects unknown
fields, so the opt-in logout harness merges the two pinned YAML documents
before the server starts. Both inputs are read from the checked-out contract at
the pinned commit; nothing is copied into this repository.

Clients and users are keyed by client_id/username. A duplicate identity is
only allowed when the two records agree on every conflicting scalar and list
member; the logout fixture's extra auto-approvals and metadata are merged in.
"""

import argparse
import socket
import sys

try:
    import yaml
except ImportError:
    print("seed merge needs PyYAML (python3-yaml)", file=sys.stderr)
    raise SystemExit(2)


class MergeError(Exception):
    pass


def load(path):
    with open(path, encoding="utf-8") as handle:
        doc = yaml.safe_load(handle)
    if not isinstance(doc, dict):
        raise MergeError(f"{path}: expected a YAML mapping")
    return doc


def merge_list(key, base, extra):
    merged = list(base)
    for item in extra:
        if item not in merged:
            merged.append(item)
    return merged


def merge_record(key, identity, base, extra, lists):
    out = dict(base)
    for field, value in extra.items():
        if field not in out:
            out[field] = value
            continue
        if field in lists and isinstance(out[field], list) and isinstance(value, list):
            out[field] = merge_list(field, out[field], value)
            continue
        if out[field] != value:
            raise MergeError(
                f"{key} {identity!r}: conflicting {field}: "
                f"{out[field]!r} vs {value!r}"
            )
    return out


def merge(base_path, extra_path, output_path):
    base = load(base_path)
    extra = load(extra_path)
    if base.get("issuer") != extra.get("issuer"):
        raise MergeError("logout seed issuer differs from the base seed issuer")
    out = dict(base)

    clients = {c["client_id"]: c for c in base.get("clients", [])}
    for client in extra.get("clients", []):
        identity = client["client_id"]
        if identity in clients:
            clients[identity] = merge_record(
                "client", identity, clients[identity], client,
                {"redirect_uris", "scopes", "grant_types", "allowed_actors",
                 "post_logout_redirect_uris"},
            )
        else:
            clients[identity] = client
    out["clients"] = list(clients.values())

    users = {u["username"]: u for u in base.get("users", [])}
    for user in extra.get("users", []):
        identity = user["username"]
        if identity in users:
            users[identity] = merge_record(
                "user", identity, users[identity], user,
                {"scopes", "auto_approve_clients"},
            )
        else:
            users[identity] = user
    out["users"] = list(users.values())

    for field, value in extra.items():
        if field not in ("issuer", "clients", "users") and field not in out:
            out[field] = value

    with open(output_path, "w", encoding="utf-8") as handle:
        yaml.safe_dump(out, handle, sort_keys=False, allow_unicode=True)


def check_port(port):
    sock = socket.socket()
    try:
        sock.bind(("127.0.0.1", port))
    except OSError:
        return 1
    finally:
        sock.close()
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--base")
    parser.add_argument("--extra")
    parser.add_argument("--out")
    parser.add_argument("--check-receiver-port", type=int)
    args = parser.parse_args()
    if args.check_receiver_port is not None:
        return check_port(args.check_receiver_port)
    missing = [name for name in ("base", "extra", "out") if getattr(args, name) is None]
    if missing:
        parser.error("required: " + ", ".join("--" + name for name in missing))
    try:
        merge(args.base, args.extra, args.out)
    except (MergeError, KeyError, TypeError) as exc:
        print(f"seed merge failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
