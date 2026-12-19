from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

LOGGER = logging.getLogger("docker-report-combiner")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, action="append", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    errors = []
    reports = []
    for report_path in args.report:
        image = report_path.stem.replace("docker-audit-", "", 1)
        try:
            report = json.loads(report_path.read_text(encoding="utf-8"))
            if not isinstance(report, dict):
                raise ValueError("Docker Scout report must be a JSON object.")
            if report.get("version") != "2.1.0" or not isinstance(
                report.get("runs"), list
            ):
                raise ValueError("Docker Scout report must be SARIF 2.1.0.")
            reports.append({"image": image, "sarif": report})
        except (OSError, json.JSONDecodeError, ValueError) as error:
            errors.append(f"Unable to read {report_path.name}: {error}")

    args.output.write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "reports": reports,
                "errors": errors,
            },
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
    )

    if errors:
        for error in errors:
            LOGGER.error("%s", error)
        return 1

    LOGGER.info("Combined %s Docker Scout reports.", len(reports))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
