#
# Copyright (c) nexB Inc. and others. All rights reserved.
# VulnerableCode is a trademark of nexB Inc.
# SPDX-License-Identifier: Apache-2.0
# See http://www.apache.org/licenses/LICENSE-2.0 for the license text.
# See https://github.com/aboutcode-org/vulnerablecode for support or download.
# See https://aboutcode.org for more information about nexB OSS projects.
#

import json
from unittest.mock import MagicMock
from unittest.mock import patch

import pytest
from django.core.validators import URLValidator

from vulnerabilities.pipelines.v2_importers.sadp_importer import SadpImporterPipeline
from vulnerabilities.pipelines.v2_importers.sadp_importer import get_supplier_containers
from vulnerabilities.pipelines.v2_importers.sadp_importer import parse_supplier_adp

SAMPLE_MULTI_SUPPLIER_CVE = {
    "cveMetadata": {
        "cveId": "CVE-2024-9999",
        "state": "PUBLIC",
    },
    "containers": {
        "cna": {
            "descriptions": [{"lang": "en", "value": "CNA description"}],
        },
        "adp": [
            {
                "providerMetadata": {"shortName": "CVE"},
                "title": "CVE Program Container",
            },
            {
                "x_adpType": "supplier",
                "providerMetadata": {"shortName": "siemens-SADP"},
                "references": [
                    {
                        "url": "https://cert-portal.siemens.com/productcert/html/ssa-123456.html",
                        "tags": ["vendor-advisory"],
                    }
                ],
            },
            {
                "x_adpType": "supplier",
                "providerMetadata": {"shortName": "redhat-SADP"},
                "datePublic": "2024-05-10T12:00:00Z",
                "descriptions": [{"lang": "en", "value": "Red Hat specific summary"}],
                "metrics": [
                    {
                        "cvssV3_1": {
                            "baseScore": 7.5,
                            "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N",
                        }
                    }
                ],
                "problemTypes": [
                    {
                        "descriptions": [
                            {"cweId": "CWE-79", "description": "CWE-79: Cross-site Scripting"}
                        ]
                    }
                ],
                "references": [
                    {
                        "url": "https://bugzilla.redhat.com/show_bug.cgi?id=12345",
                        "tags": ["issue-tracking"],
                    }
                ],
            },
        ],
    },
}


@pytest.fixture
def mock_vcs_response():
    mock_response = MagicMock()
    mock_response.dest_dir = "/mock/repo"
    mock_response.delete = MagicMock()
    return mock_response


@pytest.fixture
def mock_fetch_via_vcs(mock_vcs_response):
    with patch("vulnerabilities.pipelines.v2_importers.sadp_importer.fetch_via_vcs") as mock:
        mock.return_value = mock_vcs_response
        yield mock


@pytest.fixture
def sample_repo(tmp_path):
    records_dir = tmp_path / "Published SADP Records" / "2024" / "9xxx"
    records_dir.mkdir(parents=True)
    cve_file = records_dir / "CVE-2024-9999.json"
    cve_file.write_text(json.dumps(SAMPLE_MULTI_SUPPLIER_CVE), encoding="utf-8-sig")
    return tmp_path


def test_get_supplier_containers():
    suppliers = get_supplier_containers(SAMPLE_MULTI_SUPPLIER_CVE)
    assert len(suppliers) == 2
    assert [s["providerMetadata"]["shortName"] for s in suppliers] == [
        "siemens-SADP",
        "redhat-SADP",
    ]


def test_parse_supplier_adp_siemens_and_redhat():
    suppliers = get_supplier_containers(SAMPLE_MULTI_SUPPLIER_CVE)
    url = "https://github.com/CVEProject/sadp-pilot/blob/main/Published%20SADP%20Records/2024/9xxx/CVE-2024-9999.json"

    siemens_adv = parse_supplier_adp("CVE-2024-9999", suppliers[0], url, SAMPLE_MULTI_SUPPLIER_CVE)
    assert siemens_adv.advisory_id == "CVE-2024-9999/siemens-SADP"
    assert siemens_adv.aliases == ["CVE-2024-9999"]
    assert siemens_adv.summary == ""
    assert len(siemens_adv.references) == 1
    assert siemens_adv.severities == []

    redhat_adv = parse_supplier_adp("CVE-2024-9999", suppliers[1], url, SAMPLE_MULTI_SUPPLIER_CVE)
    assert redhat_adv.advisory_id == "CVE-2024-9999/redhat-SADP"
    assert redhat_adv.aliases == ["CVE-2024-9999"]
    assert redhat_adv.summary == "Red Hat specific summary"
    assert redhat_adv.weaknesses == [79]
    assert len(redhat_adv.severities) == 1
    assert redhat_adv.severities[0].value == "7.5"


def test_collect_advisories(sample_repo, mock_vcs_response, mock_fetch_via_vcs):
    mock_vcs_response.dest_dir = str(sample_repo)

    pipeline = SadpImporterPipeline()
    pipeline.clone()
    assert pipeline.advisories_count() == 1

    advisories = list(pipeline.collect_advisories())
    assert len(advisories) == 2
    assert {a.advisory_id for a in advisories} == {
        "CVE-2024-9999/siemens-SADP",
        "CVE-2024-9999/redhat-SADP",
    }

    validator = URLValidator()
    for advisory in advisories:
        validator(advisory.url)
        assert "%20" in advisory.url

    pipeline.clean_downloads()
    mock_vcs_response.delete.assert_called_once()
