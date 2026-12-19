from __future__ import annotations

import argparse
import json
import logging
import os
from pathlib import Path

LOGGER = logging.getLogger("docker-image-audit-report")


def sarif_severity(result: dict, rule: dict) -> str:
    result_properties = result.get("properties")
    if not isinstance(result_properties, dict):
        result_properties = {}

    rule_properties = rule.get("properties")
    if not isinstance(rule_properties, dict):
        rule_properties = {}

    severity = result_properties.get(
        "security-severity", rule_properties.get("security-severity")
    )
    if severity is None:
        severity = result_properties.get("severity", rule_properties.get("severity"))

    if isinstance(severity, str):
        severity_label = severity.strip().upper()
        if severity_label in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
            return severity_label
        try:
            score = float(severity)
        except ValueError:
            return "UNKNOWN"
    elif isinstance(severity, (int, float)) and not isinstance(severity, bool):
        score = float(severity)
    else:
        return "UNKNOWN"

    if score >= 9:
        return "CRITICAL"
    if score >= 7:
        return "HIGH"
    if score >= 4:
        return "MEDIUM"
    if score > 0:
        return "LOW"

    return "UNKNOWN"


def parse_report(report: dict) -> list[dict]:
    if report.get("version") != "2.1.0":
        raise TypeError("Docker Scout report is not a SARIF 2.1.0 document.")

    runs = report.get("runs")
    if not isinstance(runs, list):
        raise TypeError("Docker Scout SARIF report has no runs list.")

    findings = []
    for run in runs:
        if not isinstance(run, dict):
            raise TypeError("Docker Scout SARIF report contains an invalid run.")

        tool = run.get("tool")
        driver = tool.get("driver") if isinstance(tool, dict) else None
        rules = driver.get("rules", []) if isinstance(driver, dict) else []
        results = run.get("results", [])

        if not isinstance(rules, list) or not isinstance(results, list):
            raise TypeError(
                "Docker Scout SARIF report contains invalid rules or results."
            )

        rules_by_id = {}
        for rule in rules:
            if not isinstance(rule, dict):
                raise TypeError("Docker Scout SARIF report contains an invalid rule.")
            if isinstance(rule.get("id"), str):
                rules_by_id[rule["id"]] = rule

        for result in results:
            if not isinstance(result, dict):
                raise TypeError("Docker Scout SARIF report contains an invalid result.")

            rule_id = result.get("ruleId")
            rule = rules_by_id.get(rule_id, {}) if isinstance(rule_id, str) else {}
            rule_index = result.get("ruleIndex")

            if (
                not rule
                and isinstance(rule_index, int)
                and not isinstance(rule_index, bool)
                and 0 <= rule_index < len(rules)
            ):
                rule = rules[rule_index]
                rule_id = rule.get("id", rule_id)

            if not isinstance(rule_id, str):
                raise TypeError("Docker Scout SARIF result has no rule ID.")

            message = result.get("message", {})

            if not isinstance(message, dict):
                raise TypeError("Docker Scout SARIF result has an invalid message.")

            description = message.get("text") or message.get("markdown") or rule_id
            if not isinstance(description, str):
                description = rule_id

            findings.append(
                {
                    "id": rule_id,
                    "severity": sarif_severity(result, rule),
                    "description": description,
                }
            )

    return findings


def parse_combined_report(report: dict) -> list[tuple[str, list[dict]]]:
    if report.get("schemaVersion") != 1:
        raise TypeError("Combined Docker report has an unsupported schema version.")

    errors = report.get("errors", [])
    if not isinstance(errors, list) or not all(
        isinstance(error, str) for error in errors
    ):
        raise TypeError("Combined Docker report has an invalid errors list.")
    if errors:
        raise ValueError("; ".join(errors))

    report_entries = report.get("reports")
    if not isinstance(report_entries, list):
        raise TypeError("Combined Docker report has no reports list.")

    reports = []
    for entry in report_entries:
        if not isinstance(entry, dict):
            raise TypeError("Combined Docker report contains an invalid entry.")

        image = entry.get("image")
        sarif_report = entry.get("sarif")
        if not isinstance(image, str) or not isinstance(sarif_report, dict):
            raise TypeError("Combined Docker report entry has invalid image or SARIF.")
        reports.append((image, parse_report(sarif_report)))

    return reports


def safe_markdown(value: str) -> str:
    return value.replace("`", "'").replace("\r", " ").replace("\n", " ")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--expected-images", type=int, required=True)
    parser.add_argument("--job-result", required=True)
    args = parser.parse_args()

    errors = []
    reports = []
    docker_skipped = args.job_result == "skipped"

    if docker_skipped:
        if args.expected_images != 0:
            errors.append("Docker audit was skipped but reports were expected.")
    elif args.job_result != "success":
        errors.append(f"Docker image audit job finished with result {args.job_result}.")

    if not docker_skipped:
        try:
            report = json.loads(args.report.read_text(encoding="utf-8"))
            if not isinstance(report, dict):
                raise TypeError("Combined Docker report must be a JSON object.")
            reports = parse_combined_report(report)
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as error:
            errors.append(f"Unable to process Docker audit report: {error}")

        if len(reports) != args.expected_images:
            errors.append(
                f"Expected {args.expected_images} Docker image report(s), "
                f"found {len(reports)}."
            )

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as file:
            file.write("## Docker image audit\n\n")

            if docker_skipped:
                file.write("Skipped for this event.\n\n")
            elif not reports:
                file.write("No Docker Scout reports were found.\n\n")

            for image, findings in reports:
                file.write(f"### {image}\n\n")

                if not findings:
                    file.write("No fixable vulnerabilities found.\n\n")
                    continue

                file.writelines(
                    f"- `{safe_markdown(finding['severity'])}` "
                    f"`{safe_markdown(finding['id'])}`: "
                    f"{safe_markdown(finding['description'])}\n"
                    for finding in findings
                )
                file.write("\n")

            if errors:
                file.write("### Report errors\n\n")
                file.writelines(f"- {safe_markdown(error)}\n" for error in errors)

    if errors:
        for error in errors:
            LOGGER.error("%s", error)
        return 1

    if any(findings for _, findings in reports):
        LOGGER.error("Fixable Docker image vulnerabilities were found.")
        return 1

    LOGGER.info("No fixable Docker image vulnerabilities were found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
