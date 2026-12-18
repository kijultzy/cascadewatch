from __future__ import annotations

import argparse
import json
import signal
import sys
from typing import List, Optional

from src.config import Config, PROVIDERS
from src.ingestor import Ingestor
from src.server import CascadeWatchServer
from src.storage import Storage


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cascadewatch",
        description="CascadeWatch Real-Time Cloud & AI Outage & Blast-Radius Radar",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    sub.add_parser("start", help="Start HTTP/SSE server and scheduled live ingestor")
    sub.add_parser("once", help="Run a single live ingestion cycle and print JSON summary")
    sub.add_parser("health", help="Inspect SQLite WAL health and row counts")
    sub.add_parser("prune", help="Prune expired SQLite records according to retention policy")
    return parser


def main(argv: Optional[List[str]] = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    config = Config.from_env()
    storage = Storage(config.db_path)
    storage.init_db(PROVIDERS)

    if args.command == "once":
        ingestor = Ingestor(config=config, storage=storage)
        summary = ingestor.run_once(force=True)
        print(json.dumps(summary, indent=2))
        return 0

    if args.command == "health":
        snap = storage.health_snapshot()
        print(json.dumps(snap, indent=2))
        return 0 if snap["status"] == "ok" else 1

    if args.command == "prune":
        res = storage.prune_old_records(
            retention_days=config.retention_days,
            max_incidents=config.max_incidents,
            max_transitions=config.max_transitions,
            max_poll_runs=config.max_poll_runs,
        )
        print(json.dumps(res, indent=2))
        return 0

    if args.command == "start":
        server = CascadeWatchServer(config=config, storage=storage)

        def _handle_sig(signum: int, _frame: object) -> None:
            server._stop_event.set()
            raise KeyboardInterrupt()

        signal.signal(signal.SIGINT, _handle_sig)
        signal.signal(signal.SIGTERM, _handle_sig)

        server.start_background_poller(initial_poll=True)
        sys.stderr.write(
            f"[cascadewatch] listening on http://{config.host}:{server.port} "
            f"(db={config.db_path}, poll={config.poll_interval_sec}s)\n"
        )
        sys.stderr.flush()
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            pass
        finally:
            server.shutdown()
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
