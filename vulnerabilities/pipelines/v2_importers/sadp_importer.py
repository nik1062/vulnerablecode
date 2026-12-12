#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.

import json
import logging
import re
from pathlib import Path
from typing import Iterable
from urllib.parse import quote

import dateparser
from fetchcode.vcs import fetch_via_vcs

from vulnerabilities.importer import AdvisoryDataV2
from vulnerabilities.importer import ReferenceV2
from vulnerabilities.importer import VulnerabilitySeverity
from vulnerabilities.models import VulnerabilityReference
from vulnerabilities.pipelines import VulnerableCodeBaseImporterPipelineV2
from vulnerabilities.severity_systems import SCORING_SYSTEMS
from vulnerabilities.utils import get_advisory_url
from vulnerabilities.utils import get_cwe_id
from vulnerabilities.utils import get_reference_id

logger = logging.getLogger(__name__)


def get_supplier_containers(raw_data: dict) -> list[dict]:
    adp_list = raw_data.get("containers", {}).get("adp", [])
    return [adp for adp in adp_list if isinstance(adp, dict) and adp.get("x_adpType") == "supplier"]


def parse_supplier_adp(
    cve_id: str,
    supplier_adp: dict,
    advisory_url: str,
    raw_data: dict,
) -> AdvisoryDataV2:
    supplier_name = supplier_adp.get("providerMetadata", {}).get("shortName", "unknown")

    # One CVE can carry several supplier containers; the supplier name keeps ids unique.
    advisory_id = f"{cve_id}/{supplier_name}"

    summary = ""
    for desc in supplier_adp.get("descriptions", []):
        if desc.get("lang") in ["en", "en-US"]:
            summary = desc.get("value", "")
            break

    date_published = supplier_adp.get("datePublic")
    if date_published:
        date_published = dateparser.parse(
            date_published,
            settings={
                "TIMEZONE": "UTC",
                "RETURN_AS_TIMEZONE_AWARE": True,
                "TO_TIMEZONE": "UTC",
            },
        )

    severities = []
    scoring_map = {
        "cvssV4_0": SCORING_SYSTEMS["cvssv4"],
        "cvssV3_1": SCORING_SYSTEMS["cvssv3.1"],
        "cvssV3_0": SCORING_SYSTEMS["cvssv3"],
        "cvssV2_0": SCORING_SYSTEMS["cvssv2"],
    }
    for metric in supplier_adp.get("metrics", []):
        for metric_type, metric_value in metric.items():
            if metric_type in scoring_map:
                severities.append(
                    VulnerabilitySeverity(
                        system=scoring_map[metric_type],
                        value=metric_value.get("baseScore"),
                        scoring_elements=metric_value.get("vectorString"),
                    )
                )

    references = []
    ref_type_map = {
        "exploit": VulnerabilityReference.EXPLOIT,
        "issue-tracking": VulnerabilityReference.BUG,
        "mailing-list": VulnerabilityReference.MAILING_LIST,
        "third-party-advisory": VulnerabilityReference.ADVISORY,
        "vendor-advisory": VulnerabilityReference.ADVISORY,
        "vdb-entry": VulnerabilityReference.ADVISORY,
    }
    for ref in supplier_adp.get("references", []):
        url = ref.get("url")
        if not url:
            continue
        ref_type = VulnerabilityReference.OTHER
        for tag in ref.get("tags", []):
            if tag in ref_type_map:
                ref_type = ref_type_map[tag]
        references.append(
            ReferenceV2(
                reference_id=get_reference_id(url),
                url=url,
                reference_type=ref_type,
            )
        )

    weaknesses = set()
    for problem in supplier_adp.get("problemTypes", []):
        for desc in problem.get("descriptions", []):
            cwe_id = desc.get("cweId")
            if cwe_id:
                weaknesses.add(get_cwe_id(cwe_id))
            desc_text = desc.get("description", "")
            match = re.search(r"CWE-(\d+)", desc_text)
            if match:
                weaknesses.add(int(match.group(1)))

    return AdvisoryDataV2(
        advisory_id=advisory_id,
        aliases=[cve_id],
        summary=summary,
        references=references,
        date_published=date_published,
        weaknesses=sorted(weaknesses),
        url=advisory_url,
        severities=severities,
        original_advisory_text=json.dumps(raw_data, indent=2, ensure_ascii=False),
    )


class SadpImporterPipeline(VulnerableCodeBaseImporterPipelineV2):
    """
    Supplier ADP (SADP) Importer Pipeline

    Collect one advisory per supplier ADP container found in the CVE records
    published in the CVEProject/sadp-pilot repository.
    """

    pipeline_id = "sadp_importer_v2"
    datasource_id = "sadp_pilot"
    spdx_license_expression = "CC0-1.0"
    license_url = "https://github.com/CVEProject/sadp-pilot"
    repo_url = "git+https://github.com/CVEProject/sadp-pilot.git"

    precedence = 100
    exclude_from_package_todo = True

    @classmethod
    def steps(cls):
        return (
            cls.clone,
            cls.collect_and_store_advisories,
            cls.clean_downloads,
        )

    def clone(self):
        self.log(f"Cloning `{self.repo_url}`")
        self.vcs_response = fetch_via_vcs(self.repo_url)

    def advisories_count(self):
        records_dir = Path(self.vcs_response.dest_dir) / "Published SADP Records"
        return sum(1 for _ in records_dir.rglob("CVE-*.json"))

    def collect_advisories(self) -> Iterable[AdvisoryDataV2]:
        base_path = Path(self.vcs_response.dest_dir)
        records_dir = base_path / "Published SADP Records"

        for file_path in sorted(records_dir.rglob("CVE-*.json")):
            with open(file_path, encoding="utf-8-sig") as f:
                raw_data = json.load(f)

            cve_id = raw_data.get("cveMetadata", {}).get("cveId")
            if not cve_id:
                continue

            advisory_url = get_advisory_url(
                file=file_path,
                base_path=base_path,
                url="https://github.com/CVEProject/sadp-pilot/blob/main/",
            )
            advisory_url = quote(advisory_url, safe=":/")

            for supplier_adp in get_supplier_containers(raw_data):
                yield parse_supplier_adp(
                    cve_id=cve_id,
                    supplier_adp=supplier_adp,
                    advisory_url=advisory_url,
                    raw_data=raw_data,
                )

    def clean_downloads(self):
        if self.vcs_response:
            self.log("Removing cloned repository")
            self.vcs_response.delete()

    def on_failure(self):
        self.clean_downloads()
