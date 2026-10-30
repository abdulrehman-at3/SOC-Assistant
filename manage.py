#!/usr/bin/env python3
"""SOCAssist management CLI.

  python manage.py init-db                 create tables (idempotent)
  python manage.py seed [--reset]          load the simulated SOC dataset + demo accounts
  python manage.py create-admin NAME       create an admin account (password prompted)
  python manage.py regenerate-data         rebuild data/*.json from data/generate_dataset.py
"""
import argparse
import getpass
import os
import subprocess
import sys

from backend.authentication.passwords import validate_password
from backend.config import ROOT, load_config
from backend.database import connect, init_schema
from backend.errors import ApiError
from backend.services import accounts
from backend.services.ingest import seed_database


def main():
    ap = argparse.ArgumentParser(description="SOCAssist management")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init-db")
    seed = sub.add_parser("seed")
    seed.add_argument("--reset", action="store_true", help="drop all tables first (destroys existing data)")
    adm = sub.add_parser("create-admin")
    adm.add_argument("username")
    adm.add_argument("--name", default="SOC Administrator")
    adm.add_argument("--email", default="")
    sub.add_parser("regenerate-data")
    args = ap.parse_args()
    cfg = load_config()

    if args.cmd == "regenerate-data":
        return subprocess.call([sys.executable, str(ROOT / "data" / "generate_dataset.py")])
    db = connect(cfg["DATABASE"])
    try:
        if args.cmd == "init-db":
            init_schema(db)
            print("Database ready:", cfg["DATABASE"])
        elif args.cmd == "seed":
            if cfg["ENV"] == "production" and not (cfg["DEMO_ADMIN_PASSWORD"] and cfg["DEMO_ANALYST_PASSWORD"]):
                sys.exit("Refusing to seed demo accounts in production without DEMO_ADMIN_PASSWORD / DEMO_ANALYST_PASSWORD.")
            counts = seed_database(db, cfg["DATA_DIR"], reset=args.reset, admin_password=cfg["DEMO_ADMIN_PASSWORD"],
                                   analyst_password=cfg["DEMO_ANALYST_PASSWORD"], hash_method=cfg["PASSWORD_HASH_METHOD"])
            print("Seeded:", counts)
        elif args.cmd == "create-admin":
            init_schema(db)
            password = os.getenv("SOCASSIST_ADMIN_PASSWORD") or getpass.getpass("Password: ")
            validate_password(password, args.username)
            row = accounts.create_analyst(db, {"username": args.username, "full_name": args.name, "email": args.email,
                                               "role": "admin", "password": password}, cfg["PASSWORD_HASH_METHOD"])
            print("Created admin:", row["username"])
    except (ApiError, RuntimeError) as exc:
        sys.exit(f"Error: {getattr(exc, 'message', exc)}")
    finally:
        db.close()


if __name__ == "__main__":
    main()
