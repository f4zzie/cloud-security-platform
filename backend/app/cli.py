"""Command line: ``cspm <command>``."""

from __future__ import annotations

import argparse
import getpass
import secrets
import sys
from pathlib import Path

from pydantic import ValidationError
from sqlalchemy import func, select
from sqlalchemy.orm import Session, sessionmaker

from backend.app import __version__
from backend.app import models as m
from backend.app.config import Settings, get_settings
from backend.app.db import create_db_engine, is_current, migrate, session_factory
from backend.app.errors import AppError
from backend.app.logs import configure_logging
from backend.app.services import audit, auth, external, scans, store
from backend.app.services.scans import ScanRunner
from collectors.documents import DocumentError
from collectors.fixture import FIXTURES, parse_upload
from collectors.importers import parse_prowler, read_custodian_directory

ACTOR = "command line"
SAMPLES = Path(__file__).resolve().parents[2] / "collectors" / "samples"


class CommandError(RuntimeError):
    pass


def _factory(settings: Settings) -> sessionmaker[Session]:
    engine = create_db_engine(settings.database_url)
    if not is_current(engine):
        raise CommandError("the database schema is not up to date; run: cspm migrate")
    return session_factory(engine)


def _analyse(settings: Settings, factory: sessionmaker[Session]) -> None:
    ScanRunner(factory, settings).run_all()


def cmd_generate_secret(_: argparse.Namespace) -> None:
    print(secrets.token_urlsafe(48))


def cmd_migrate(_: argparse.Namespace) -> None:
    migrate(create_db_engine(get_settings().database_url))
    print("The database schema is up to date.")


def cmd_create_admin(args: argparse.Namespace) -> None:
    factory = _factory(get_settings())
    generated = None
    if args.generate:
        password = generated = secrets.token_urlsafe(18)
    elif sys.stdin.isatty():
        password = getpass.getpass("Password: ")
        if password != getpass.getpass("Repeat the password: "):
            raise CommandError("the passwords differ")
    else:
        password = sys.stdin.readline().rstrip("\n")
    with factory() as db:
        user = auth.create_user(db, args.username, password, "admin")
        audit.record(db, ACTOR, "user.create", user.username, role="admin")
        db.commit()
    print(f"Created administrator {args.username.strip().lower()}.")
    if generated:
        print(f"Password (shown once): {generated}")


def cmd_unlock(args: argparse.Namespace) -> None:
    with _factory(get_settings())() as db:
        count = auth.unlock(db, ACTOR, args.username)
    print(f"Ended {count} login wait(s) for {args.username}.")


def cmd_seed_demo(args: argparse.Namespace) -> None:
    settings = get_settings()
    factory = _factory(settings)
    with factory() as db:
        if db.scalar(select(func.count(m.Scan.id)).where(m.Scan.source == "fixture")) and not args.again:
            raise CommandError("demo data is present already; use --again to add another set")
    for name in FIXTURES:
        with factory() as db:
            scans.queue_fixture(db, ACTOR, name)
            db.commit()
        _analyse(settings, factory)
    with factory() as db:
        findings = parse_prowler((SAMPLES / "prowler-meridian.ocsf.json").read_bytes())
        external.save_import(db, ACTOR, findings)
        external.save_import(db, ACTOR, read_custodian_directory(SAMPLES / "custodian"))
        db.commit()
    _analyse(settings, factory)
    with factory() as db:
        scan = store.latest_scan(db)
        assert scan is not None
        print(
            f"Loaded the fictional organisation: {scan.summary['assets']} resources, {scan.summary['paths']} attack paths."
        )


def cmd_import(args: argparse.Namespace) -> None:
    settings = get_settings()
    factory = _factory(settings)
    with factory() as db:
        if args.kind == "snapshot":
            scan = scans.store_upload(
                db, ACTOR, parse_upload(args.path.read_bytes()), args.label or args.path.name
            )
            message = f"Stored as scan {scan.id}."
        else:
            findings = (
                parse_prowler(args.path.read_bytes())
                if args.kind == "prowler"
                else read_custodian_directory(args.path)
            )
            if not findings:
                raise CommandError("the input contains no findings")
            message = f"Imported {external.save_import(db, ACTOR, findings)['imported']} findings."
        db.commit()
    _analyse(settings, factory)
    print(message)


def cmd_serve(args: argparse.Namespace) -> None:
    import uvicorn

    from backend.app.main import create_app

    settings = get_settings()
    _factory(settings)
    # One process: scans run in a thread of the server.
    uvicorn.run(
        create_app(settings), host=args.host or settings.host, port=args.port or settings.port, log_config=None,
        server_header=False, proxy_headers=False,
    )  # fmt: skip


def parser() -> argparse.ArgumentParser:
    root = argparse.ArgumentParser(prog="cspm", description="Cloud security posture and attack path analysis")
    root.add_argument("--version", action="version", version=__version__)
    commands = root.add_subparsers(dest="command", required=True)
    commands.add_parser("generate-secret", help="print a value for CSPM_SECRET_KEY").set_defaults(
        run=cmd_generate_secret
    )
    commands.add_parser("migrate", help="create or update the database schema").set_defaults(run=cmd_migrate)
    admin = commands.add_parser("create-admin", help="create an administrator")
    admin.add_argument("username")
    admin.add_argument("--generate", action="store_true", help="generate a password and print it once")
    admin.set_defaults(run=cmd_create_admin)
    unlock = commands.add_parser("unlock", help="end every login wait of a user name")
    unlock.add_argument("username")
    unlock.set_defaults(run=cmd_unlock)
    demo = commands.add_parser("seed-demo", help="load the fictional demo organisation")
    demo.add_argument("--again", action="store_true", help="add the demo scans even if they are present")
    demo.set_defaults(run=cmd_seed_demo)
    importer = commands.add_parser("import", help="import a snapshot or scanner output")
    importer.add_argument("kind", choices=("snapshot", "prowler", "custodian"))
    importer.add_argument("path", type=Path, help="a file, or Custodian's output directory")
    importer.add_argument("--label", default="", help="name of the stored snapshot")
    importer.set_defaults(run=cmd_import)
    serve = commands.add_parser("serve", help="start the web application")
    serve.add_argument("--host")
    serve.add_argument("--port", type=int)
    serve.set_defaults(run=cmd_serve)
    return root


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    try:
        if args.command not in ("generate-secret",):
            configure_logging(get_settings().log_level if args.command == "serve" else "WARNING")
        args.run(args)
    except ValidationError as error:
        # Only messages: the rejected values may be secrets.
        for item in error.errors(include_input=False, include_url=False, include_context=False):
            print(
                f"configuration error: {'.'.join(map(str, item['loc']))} {item['msg']}".strip(),
                file=sys.stderr,
            )
        return 2
    except (CommandError, DocumentError, OSError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except AppError as error:
        print(f"error: {error.message}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
