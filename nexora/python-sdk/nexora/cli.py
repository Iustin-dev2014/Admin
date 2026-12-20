"""Command line interface for UMN NEXORA."""
from __future__ import annotations

import argparse
import json

from . import list_pages, publish, unpublish


def main() -> None:
    parser = argparse.ArgumentParser(prog="nexora", description="UMN NEXORA developer tools")
    commands = parser.add_subparsers(dest="command", required=True)
    pages = commands.add_parser("pages", help="Manage published NEXORA Pages")
    actions = pages.add_subparsers(dest="pages_action", required=True)

    deploy = actions.add_parser("deploy", help="Publish the current session's HTTP service")
    deploy.add_argument("--port", type=int, default=8080)
    deploy.add_argument("--subdomain", required=True)
    deploy.add_argument("--public", action="store_true", help="Make the page accessible without a NEXORA login")

    remove = actions.add_parser("unpublish", help="Remove a published page")
    remove.add_argument("--subdomain", required=True)

    actions.add_parser("list", help="List pages owned by the current account")
    args = parser.parse_args()

    if args.command == "pages" and args.pages_action == "deploy":
        if not args.public:
            parser.error("pages deploy requires --public")
        publish(port=args.port, subdomain=args.subdomain, public=True)
    elif args.command == "pages" and args.pages_action == "unpublish":
        if unpublish(args.subdomain):
            print(f"Unpublished {args.subdomain}.pages.umn.internal")
    elif args.command == "pages" and args.pages_action == "list":
        print(json.dumps(list_pages(), indent=2))


if __name__ == "__main__":
    main()
