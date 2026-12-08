import pytest
from sqlalchemy import select

from api.routes import parse_asset_csv
from models import db_models as M
from tests.factories import make_client

FTB = ('﻿"Oracle Solaris 11.3, Thales 10K HSM, Oracle VM (LMON), Windows 11, '
       'ATM Machines (Wincor ProCash 280, ProCash 2000xe, Diebold DN100D), Desktops, '
       'POS Terminals (Ingenico, Nexgo, Wiza)"\r\n').encode("utf-8")


def names(raw):
    return [r["asset_name"] for r in parse_asset_csv(raw)]


def test_single_quoted_list_with_bom_and_brackets():
    assert names(FTB) == [
        "Oracle Solaris 11.3", "Thales 10K HSM", "Oracle VM (LMON)", "Windows 11",
        "ATM Machines (Wincor ProCash 280, ProCash 2000xe, Diebold DN100D)", "Desktops",
        "POS Terminals (Ingenico, Nexgo, Wiza)",
    ]


def test_header_with_cpe_column():
    raw = b"Asset Name,CPE\nFortiOS 7.2,cpe:2.3:o:fortinet:fortios:7.2:*:*:*:*:*:*:*\nApache Tomcat,\n"
    rows = parse_asset_csv(raw)
    assert rows[0] == {"asset_name": "FortiOS 7.2", "cpe_string": "cpe:2.3:o:fortinet:fortios:7.2:*:*:*:*:*:*:*"}
    assert rows[1] == {"asset_name": "Apache Tomcat", "cpe_string": None}


def test_one_per_line_and_name_cpe_pairs():
    assert names(b"FortiOS\nApache Tomcat\n\nfortios\n") == ["FortiOS", "Apache Tomcat"]
    rows = parse_asset_csv(b"Cisco IOS XE,cpe:2.3:o:cisco:ios_xe:-:*:*:*:*:*:*:*\n")
    assert rows == [{"asset_name": "Cisco IOS XE", "cpe_string": "cpe:2.3:o:cisco:ios_xe:-:*:*:*:*:*:*:*"}]


def test_grid_and_unquoted_line_and_semicolons():
    assert names(b"FortiGate,Palo Alto PA-3220\nOracle Exadata,Ubuntu 22.04 LTS\n") == [
        "FortiGate", "Palo Alto PA-3220", "Oracle Exadata", "Ubuntu 22.04 LTS"]
    assert names(b"Oracle Linux 7.6; Red Hat 8.10; Windows 10 Pro") == [
        "Oracle Linux 7.6", "Red Hat 8.10", "Windows 10 Pro"]


def test_header_names_are_not_mistaken_for_assets():
    assert names(b"Product\nOracle Database Appliance\n") == ["Oracle Database Appliance"]
    assert names(b"Oracle Database Appliance\nZoom\n") == ["Oracle Database Appliance", "Zoom"]


async def test_import_endpoint_merges_and_dedupes(admin_client, db):
    c = await make_client(db, name="FTB", assets=("Windows 11",))
    r = await admin_client.post(f"/api/clients/{c.id}/assets/import-csv",
                                files={"file": ("ftb.csv", FTB, "text/csv")})
    assert r.status_code == 200, r.text
    body = r.json()
    assert (body["imported"], body["skipped"], body["total"]) == (6, 1, 7)
    got = (await db.execute(select(M.ClientAsset.asset_name).where(M.ClientAsset.client_id == c.id))).scalars().all()
    assert len(got) == 7 and "POS Terminals (Ingenico, Nexgo, Wiza)" in got


async def test_empty_file_rejected(admin_client, db):
    c = await make_client(db)
    r = await admin_client.post(f"/api/clients/{c.id}/assets/import-csv",
                                files={"file": ("e.csv", b"\xef\xbb\xbf\n", "text/csv")})
    assert r.status_code == 400
