import argparse
import json

from . import baseline, detect, store


def cmd_ingest(args):
    conn = store.connect(args.db)
    result = store.ingest(conn, args.conn, args.dns)
    print(f"ingested flows={result['flows']} dns={result['dns']} "
          f"skipped_duplicates={result['skipped']}")


def cmd_baseline(args):
    conn = store.connect(args.db)
    result = baseline.build(conn)
    print(f"baseline pairs={result['pairs']} macs={result['macs']} frozen={baseline.is_frozen(conn)}")


def cmd_detect(args):
    conn = store.connect(args.db)
    alerts = detect.run(conn)
    if args.out:
        with open(args.out, "w", encoding="utf-8") as handle:
            for alert in alerts:
                handle.write(json.dumps(alert) + "\n")
    for alert in alerts:
        print(f"{alert['time']} {alert['rule']:<13} {alert['src']:>15} -> "
              f"{alert['dst']}:{alert['dst_port']} [{alert['attck']}] {alert['detail']}")
    print(f"total alerts={len(alerts)}")


def cmd_reset(args):
    conn = store.connect(args.db)
    store.reset(conn)
    print("reset done")


def build_parser():
    parser = argparse.ArgumentParser(prog="netsumon")
    parser.add_argument("--db", default=store.DEFAULT_DB)
    sub = parser.add_subparsers(dest="command", required=True)

    p_ingest = sub.add_parser("ingest")
    p_ingest.add_argument("--conn")
    p_ingest.add_argument("--dns")
    p_ingest.set_defaults(func=cmd_ingest)

    p_base = sub.add_parser("baseline")
    p_base.add_argument("--freeze", action="store_true")
    p_base.set_defaults(func=cmd_baseline)

    p_detect = sub.add_parser("detect")
    p_detect.add_argument("--out")
    p_detect.set_defaults(func=cmd_detect)

    p_reset = sub.add_parser("reset")
    p_reset.set_defaults(func=cmd_reset)
    return parser


def main(argv=None):
    args = build_parser().parse_args(argv)
    args.func(args)


if __name__ == "__main__":
    main()
