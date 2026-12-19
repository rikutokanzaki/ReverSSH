from __future__ import annotations

import argparse
import json
import logging
import os
import re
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


def normalize_fixed_version(value: object) -> str | None:
    if value is None:
        return None

    if isinstance(value, str):
        versions = [value.strip()]
    elif isinstance(value, list) and all(isinstance(item, str) for item in value):
        versions = [item.strip() for item in value]
    else:
        raise TypeError("Docker Scout SARIF fixed_in value has an invalid type.")

    versions = [
        version
        for version in versions
        if version
        and version.casefold()
        not in {"not fixed", "no fix", "no fix available", "none", "n/a", "-"}
    ]
    return ", ".join(versions) if versions else None


def fixed_version_from_help(rule: dict) -> tuple[bool, str | None]:
    help_content = rule.get("help")
    if not isinstance(help_content, dict):
        return False, None

    for key in ("markdown", "text"):
        content = help_content.get(key)
        if not isinstance(content, str):
            continue

        for line in content.splitlines():
            match = re.search(r"fixed version\b(.*)", line, re.IGNORECASE)
            if not match:
                continue

            value = match.group(1).strip().lstrip("|:").strip()
            value = value.split("|", maxsplit=1)[0].strip()
            if not value:
                raise TypeError("Docker Scout SARIF has an empty fixed version.")
            return True, normalize_fixed_version(value)

    return False, None


def fixed_version_from_sarif(result: dict, rule: dict) -> tuple[bool, str | None]:
    for item in (result, rule):
        properties = item.get("properties")
        if isinstance(properties, dict) and "fixed_in" in properties:
            return True, normalize_fixed_version(properties["fixed_in"])

    return fixed_version_from_help(rule)


def package_from_sarif(result: dict, rule: dict) -> tuple[str, str]:
    purls = []
    for item in (result, rule):
        properties = item.get("properties")
        purl = properties.get("purl") if isinstance(properties, dict) else None
        if isinstance(purl, str):
            purls.append(purl)

    help_content = rule.get("help")
    if isinstance(help_content, dict):
        for key in ("markdown", "text"):
            content = help_content.get(key)
            if isinstance(content, str):
                match = re.search(r"pkg:[^\s|`<>]+", content)
                if match:
                    purls.append(match.group().rstrip(",);"))

    for purl in purls:
        package = purl.split("?", maxsplit=1)[0].split("#", maxsplit=1)[0]
        package_path, separator, version = package.partition("@")
        package_name = package_path.rsplit("/", maxsplit=1)[-1]
        if package_name:
            return package_name, version if separator and version else "unknown"

    return "unknown", "unknown"


def parse_report(report: dict) -> tuple[list[dict], list[dict]]:
    if report.get("version") != "2.1.0":
        raise TypeError("Docker Scout report is not a SARIF 2.1.0 document.")

    runs = report.get("runs")
    if not isinstance(runs, list):
        raise TypeError("Docker Scout SARIF report has no runs list.")

    fixable = []
    unfixable = []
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

            has_fixability_data, fixed_version = fixed_version_from_sarif(result, rule)
            if not has_fixability_data:
                raise TypeError(
                    f"Docker Scout SARIF has no fixed-version information for "
                    f"{rule_id}."
                )
            package, installed_version = package_from_sarif(result, rule)

            finding = {
                "id": rule_id,
                "severity": sarif_severity(result, rule),
                "package": package,
                "installedVersion": installed_version,
                "description": description,
                "fixedVersion": fixed_version,
            }
            if fixed_version:
                fixable.append(finding)
            else:
                unfixable.append(finding)

    return fixable, unfixable


def safe_markdown(value: str) -> str:
    return value.replace("`", "'").replace("\r", " ").replace("\n", " ")


def image_name(report_path: Path) -> str:
    prefix = "docker-audit-"
    stem = report_path.stem

    if not stem.startswith(prefix):
        raise ValueError(f"Report filename must start with {prefix}.")

    name = stem[len(prefix) :]
    if not name:
        raise ValueError("Report filename does not specify an image.")

    return name


def parse_image_source(value: str) -> tuple[str, str, str]:
    parts = value.split("|", maxsplit=2)
    if len(parts) != 3 or not all(parts):
        raise ValueError(
            "Image sources must use the format <name>|<dockerfile>|<image-tag>."
        )
    return parts[0], parts[1], parts[2]


def parse_verified_fix(value: str) -> tuple[str, str, str]:
    parts = value.split("|", maxsplit=2)
    if len(parts) != 3 or not all(parts):
        raise ValueError(
            "Verified fixes must use the format "
            "<image>|<cve>|<candidate-image>."
        )
    return parts[0], parts[1], parts[2]


def write_findings(
    file,
    heading: str,
    findings: list[dict],
    sources: dict[str, tuple[str, str]],
    fixable: bool,
) -> None:
    file.write(f"### {heading}\n\n")

    displayed = 0
    for image, source in sources.items():
        dockerfile, image_tag = source
        for finding in findings:
            if finding["image"] != image:
                continue
            if finding["severity"] not in {"HIGH", "CRITICAL"}:
                continue

            transition = (
                f" -> {finding['fixedVersion']}" if fixable else ""
            )
            file.write(
                f"- `{safe_markdown(finding['id'])}` in "
                f"`{safe_markdown(finding['package'])}` "
                f"({safe_markdown(finding['installedVersion'])}{transition})\n"
            )
            file.write(
                f"  - {safe_markdown(dockerfile)} [final-image]/final "
                f"({safe_markdown(image_tag)})\n"
            )
            displayed += 1

    if not displayed:
        file.write("No HIGH/CRITICAL vulnerabilities were found.\n")
    file.write("\n")


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    parser = argparse.ArgumentParser()
    parser.add_argument("--report", type=Path, action="append", required=True)
    parser.add_argument("--expected-image", action="append", required=True)
    parser.add_argument("--image-source", action="append", required=True)
    parser.add_argument(
        "--verified-fix",
        action="append",
        default=[],
        help=(
            "A remediation verified by building and scanning a candidate image, "
            "in the form <image>|<cve>|<candidate-image>."
        ),
    )
    parser.add_argument(
        "--recommendation",
        action="append",
        type=Path,
        default=[],
        help="Docker Scout base-image recommendation report to include.",
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()

    errors = []
    expected_images = set(args.expected_image)
    image_sources = {}
    for value in args.image_source:
        try:
            image, dockerfile, tag = parse_image_source(value)
            if image in image_sources:
                errors.append(f"Duplicate image source for {image}.")
            image_sources[image] = (dockerfile, tag)
        except ValueError as error:
            errors.append(str(error))

    if len(expected_images) != len(args.expected_image):
        errors.append("Expected image names must be unique.")
    if expected_images != set(image_sources):
        errors.append("Image sources must match the expected images.")

    verified_fixes = {}
    for value in args.verified_fix:
        try:
            image, cve, candidate = parse_verified_fix(value)
            if image not in expected_images:
                raise ValueError(f"Unexpected image name in verified fix: {image}.")
            key = (image, cve)
            if key in verified_fixes:
                raise ValueError(f"Duplicate verified fix for {image}/{cve}.")
            verified_fixes[key] = candidate
        except ValueError as error:
            errors.append(str(error))

    reports = {}

    seen_images = set()
    for report_path in args.report:
        try:
            image = image_name(report_path)
            if image not in expected_images:
                raise ValueError(f"Unexpected image name: {image}.")
            if image in seen_images:
                raise ValueError(f"Duplicate report for {image}.")

            report = json.loads(report_path.read_text(encoding="utf-8"))
            if not isinstance(report, dict):
                raise TypeError("Docker Scout report must be a JSON object.")
            fixable, unfixable = parse_report(report)
            reports[image] = {
                "image": image,
                "fixable": [
                    {**finding, "image": image} for finding in fixable
                ],
                "unfixable": [
                    {**finding, "image": image} for finding in unfixable
                ],
                "sarif": report,
            }
            seen_images.add(image)
        except (OSError, json.JSONDecodeError, TypeError, ValueError) as error:
            errors.append(f"Unable to process {report_path.name}: {error}")

    missing_images = expected_images - seen_images
    if missing_images:
        errors.append(
            f"Missing Docker image report(s) for: {', '.join(sorted(missing_images))}."
        )

    recommendations = []
    for recommendation_path in args.recommendation:
        try:
            recommendations.append(
                {
                    "path": str(recommendation_path),
                    "available": True,
                    "content": recommendation_path.read_text(encoding="utf-8"),
                }
            )
        except OSError:
            recommendations.append(
                {
                    "path": str(recommendation_path),
                    "available": False,
                    "content": "",
                }
            )

    args.output.write_text(
        json.dumps(
            {
                "schemaVersion": 1,
                "reports": list(reports.values()),
                "verifiedFixes": [
                    {
                        "image": image,
                        "id": cve,
                        "candidateImage": candidate,
                    }
                    for (image, cve), candidate in sorted(verified_fixes.items())
                ],
                "baseImageRecommendations": recommendations,
                "errors": errors,
            },
            separators=(",", ":"),
        )
        + "\n",
        encoding="utf-8",
    )

    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as file:
            file.write("## Docker image audit\n\n")
            file.write(
                "Docker Scout scans the final image built from every tracked Dockerfile. "
                "A Scout fixed version alone is not treated as a verified Dockerfile "
                "remediation.\n\n"
            )

            all_fixable = [
                finding
                for report in reports.values()
                for finding in report["fixable"]
            ]
            all_unfixable = [
                finding
                for report in reports.values()
                for finding in report["unfixable"]
            ]
            write_findings(
                file,
                "HIGH/CRITICAL vulnerabilities with a package-level fix",
                all_fixable,
                image_sources,
                True,
            )

            verified_findings = [
                finding
                for finding in all_fixable
                if (finding["image"], finding["id"]) in verified_fixes
            ]
            file.write("### Verified Dockerfile remediations (CI gate)\n\n")
            if verified_findings:
                for finding in verified_findings:
                    candidate = verified_fixes[(finding["image"], finding["id"])]
                    file.write(
                        f"- `{safe_markdown(finding['id'])}` in "
                        f"`{safe_markdown(finding['package'])}`: verified candidate "
                        f"`{safe_markdown(candidate)}`\n"
                    )
            else:
                file.write("No verified Dockerfile remediations were provided.\n")
            file.write("\n")

            file.write("### Docker Scout base-image recommendations\n\n")
            available_recommendations = [
                recommendation
                for recommendation in recommendations
                if recommendation["available"]
            ]
            if available_recommendations:
                for recommendation in available_recommendations:
                    file.write(f"#### {safe_markdown(recommendation['path'])}\n\n")
                    file.write("```text\n")
                    file.write(safe_markdown(recommendation["content"]))
                    if not recommendation["content"].endswith("\n"):
                        file.write("\n")
                    file.write("```\n\n")
            else:
                file.write("No Docker Scout base-image recommendations were collected.\n\n")
            write_findings(
                file,
                "HIGH/CRITICAL vulnerabilities without a known fix",
                all_unfixable,
                image_sources,
                False,
            )

            if errors:
                file.write("### Report errors\n\n")
                file.writelines(f"- {safe_markdown(error)}\n" for error in errors)

    if errors:
        for error in errors:
            LOGGER.error("%s", error)
        return 1

    if any(
        finding["severity"] in {"HIGH", "CRITICAL"}
        for report in reports.values()
        for finding in report["fixable"]
        if (finding["image"], finding["id"]) in verified_fixes
    ):
        LOGGER.error("Verified Dockerfile remediations are still vulnerable.")
        return 1

    if any(
        finding["severity"] in {"HIGH", "CRITICAL"}
        for report in reports.values()
        for finding in report["fixable"]
    ):
        LOGGER.warning(
            "Package-level fixes exist, but no Dockerfile remediation was verified."
        )
    else:
        LOGGER.info("No fixable Docker image vulnerabilities were found.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
