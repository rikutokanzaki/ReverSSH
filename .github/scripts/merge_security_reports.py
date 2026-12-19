from __future__ import annotations

import argparse
import json
import logging
from pathlib import Path

LOGGER = logging.getLogger("security-report-merger")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    parser = argparse.ArgumentParser()
    parser.add_argument("--cargo-report", type=Path, required=True)
    parser.add_argument("--docker-report", type=Path, required=True)
    parser.add_argument("--cargo-job-result", required=True)
    parser.add_argument("--docker-job-result", required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    errors = []
    cargo_report = None
    try:
        cargo_report = json.loads(args.cargo_report.read_text(encoding="utf-8"))
        if not isinstance(cargo_report, dict):
            raise ValueError("Cargo audit report must be a JSON object.")
    except (OSError, json.JSONDecodeError, ValueError) as error:
        errors.append(f"Unable to read Cargo audit report: {error}")

    docker_report = None
    if args.docker_job_result != "skipped":
        try:
            docker_report = json.loads(args.docker_report.read_text(encoding="utf-8"))
            if not isinstance(docker_report, dict):
                raise ValueError("Docker Scout report must be a JSON object.")
        except (OSError, json.JSONDecodeError, ValueError) as error:
            errors.append(f"Unable to read Docker Scout report: {error}")

    if args.cargo_job_result != "success":
        errors.append(f"Cargo audit job finished with result {args.cargo_job_result}.")
    if args.docker_job_result not in {"success", "skipped"}:
        errors.append(
            f"Docker image audit job finished with result {args.docker_job_result}."
        )

    args.output.write_text(
        json.dumps(
            {
                "cargo": cargo_report,
                "docker": docker_report,
                "docker_skipped": args.docker_job_result == "skipped",
                "errors": errors,
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )

    if errors:
        for error in errors:
            LOGGER.error("%s", error)
        return 1

    LOGGER.info("Merged Cargo and Docker audit reports.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
