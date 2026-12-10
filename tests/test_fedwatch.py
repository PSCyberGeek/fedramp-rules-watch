"""Run with: python -m unittest discover -s tests"""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "scripts"))
import fedwatch as fw  # noqa: E402

BASE = {
    "info": {"version": "1", "last_updated": "2026-01-01"},
    "FRD": {"info": {"name": "FedRAMP Definitions"}, "data": {"all": {
        "FRD-ACV": {"term": "Accepted Vulnerability", "definition": "A vulnerability the provider will not fix."}}}},
    "FRR": {"VDR": {
        "info": {"name": "Vulnerability Detection and Response", "effective": {"date": {"obtain": "2026-12-07"}}},
        "data": {"all": {"TFR": {
            "VDR-TFR-NMV": {"name": "Non-Machine Validation", "statement": "Providers SHOULD validate quarterly.",
                            "force": "SHOULD", "timeframe_type": "months", "timeframe_num": 3,
                            "controls": ["ra-5"], "updated": [{"date": "2026-06-24", "comment": "Launch"}]},
            "VDR-TFR-OLD": {"name": "Old Rule", "statement": "Providers MAY do the old thing every month without fail."}}}}}},
    "KSI": {}, "CTL": {},
}


class DiffTests(unittest.TestCase):
    def diff(self, mutate):
        new = copy.deepcopy(BASE)
        mutate(new)
        return fw.diff_docs(BASE, new)

    def test_no_change(self):
        self.assertTrue(fw.is_empty(fw.diff_docs(BASE, copy.deepcopy(BASE))))

    def test_changelog_only_is_ignored(self):
        def m(d):
            d["FRR"]["VDR"]["data"]["all"]["TFR"]["VDR-TFR-NMV"]["updated"].append({"date": "x", "comment": "y"})
        self.assertTrue(fw.is_empty(self.diff(m)))

    def test_obligation_strengthened(self):
        def m(d):
            r = d["FRR"]["VDR"]["data"]["all"]["TFR"]["VDR-TFR-NMV"]
            r["force"], r["statement"] = "MUST", "Providers MUST validate quarterly."
        x = self.diff(m)["changed"][0]
        self.assertEqual(x["grade"], "substantive")
        self.assertTrue(any("stronger" in s for s in x["sentences"]))
        self.assertTrue(any("Normative keywords" in s for s in x["sentences"]))

    def test_deadline_change(self):
        def m(d):
            d["FRR"]["VDR"]["data"]["all"]["TFR"]["VDR-TFR-NMV"]["timeframe_num"] = 1
        x = self.diff(m)["changed"][0]
        self.assertIn("Deadline changed: **3 months** → **1 month**.", x["sentences"])

    def test_per_class_obligation_and_deadline(self):
        def m(d):
            r = d["FRR"]["VDR"]["data"]["all"]["TFR"]["VDR-TFR-NMV"]
            del r["force"], r["timeframe_num"]          # unit stays on top, numbers move per class
            r["varies_by_class"] = {"a": {"force": "MAY", "timeframe_num": 6},
                                    "b": {"force": "SHOULD", "timeframe_num": 3}}
        x = self.diff(m)["changed"][0]
        self.assertIn("Obligation level changed: Class A **SHOULD** → **MAY** (weaker).", x["sentences"])
        self.assertIn("Deadline changed: Class A **3 months** → **6 months**.", x["sentences"])
        self.assertFalse(any("Class B" in s_ for s_ in x["sentences"]))   # B unchanged in effect

    def test_mapping_only(self):
        def m(d):
            d["FRR"]["VDR"]["data"]["all"]["TFR"]["VDR-TFR-NMV"]["controls"] = ["ra-5", "si-2"]
        x = self.diff(m)["changed"][0]
        self.assertEqual(x["grade"], "mapping")

    def test_editorial(self):
        def m(d):
            d["FRD"]["data"]["all"]["FRD-ACV"]["definition"] = "A vulnerability the provider will not fix"
        self.assertEqual(self.diff(m)["changed"][0]["grade"], "editorial")

    def test_add_remove_and_reid(self):
        def m(d):
            tfr = d["FRR"]["VDR"]["data"]["all"]["TFR"]
            tfr["VDR-TFR-NEW"] = tfr.pop("VDR-TFR-OLD")
            tfr["VDR-TFR-ADD"] = {"name": "Brand New", "statement": "Providers MUST do something new."}
        d = self.diff(m)
        self.assertEqual([r["id"] for r in d["added"]], ["VDR-TFR-ADD"])
        self.assertEqual(d["removed"], [])
        self.assertEqual((d["renamed"][0]["from"], d["renamed"][0]["to"]), ("VDR-TFR-OLD", "VDR-TFR-NEW"))

    def test_effective_date(self):
        def m(d):
            d["FRR"]["VDR"]["info"]["effective"]["date"]["obtain"] = "2027-01-04"
        d = self.diff(m)
        self.assertEqual(d["meta"][0]["fields"][0]["label"], "Effective date (obtain)")
        self.assertTrue(any("2027-01-04" in s for s in fw.glance(d)))


P4 = "20x-phase4-pilot-rules.json"
OVERLAY = {
    "info": {"title": "FedRAMP 20x Phase 4 Pilot Rules (Overlay)", "version": "01", "last_updated": "2026-12-08"},
    "FRD": {"info": {"name": "FedRAMP Definitions"}, "data": {"all": {
        "FRD-FPS": {"term": "Foreign Person", "definition": "Has the meaning given in 31 CFR 800.224."}}}},
    "KSI": {"PIY": {"id": "KSI-PIY", "name": "Policy and Inventory", "indicators": {
        "KSI-PIY-DFC": {"name": "Detecting FOCI Changes", "statement": "Changes in foreign ownership are detected."}}}},
}


class OverlayTests(unittest.TestCase):
    """The Phase 4 pilot overlay: reported in full when it first appears, never blocking the main file."""

    def setUp(self):
        import subprocess
        import tempfile
        self.run_git = lambda repo, *a: subprocess.run(["git", "-C", str(repo), *a], check=True,
                                                       capture_output=True, text=True).stdout
        self.tmp = Path(tempfile.mkdtemp())
        self.up = self.tmp / "upstream"
        self.up.mkdir()
        self.run_git(self.up, "init", "-q", "-b", "main")
        self.run_git(self.up, "config", "user.email", "t@example.com")
        self.run_git(self.up, "config", "user.name", "t")
        self.commit({fw.RULES_FILE: BASE}, "consolidated v1")
        # Point every output path at the temp folder.
        self.saved = (fw.REPORTS, fw.DOCS, fw.PREVIEW_STATE, [s["state"] for s in fw.SOURCES])
        fw.DOCS = self.tmp / "docs"
        fw.REPORTS = fw.DOCS / "reports"
        fw.PREVIEW_STATE = self.tmp / "state" / "preview.json"
        for s in fw.SOURCES:
            s["state"] = self.tmp / "state" / f"{s['key']}.json"
        main_sha = self.run_git(self.up, "rev-parse", "HEAD").strip()
        fw.write_state(main_sha, "1", fw.SOURCES[0]["state"])

    def tearDown(self):
        import shutil
        fw.REPORTS, fw.DOCS, fw.PREVIEW_STATE, states = self.saved
        for s, p in zip(fw.SOURCES, states):
            s["state"] = p
        shutil.rmtree(self.tmp, ignore_errors=True)

    def commit(self, files: dict, msg: str):
        import json
        for name, doc in files.items():
            (self.up / name).write_text(doc if isinstance(doc, str) else json.dumps(doc))
        self.run_git(self.up, "add", "-A")
        self.run_git(self.up, "commit", "-q", "-m", msg)

    def check(self):
        import os
        out = self.tmp / "out.txt"
        out.write_text("")
        os.environ["GITHUB_OUTPUT"] = str(out)
        try:
            fw.cmd_check(type("A", (), {"upstream": str(self.up), "issue_dir": str(self.tmp / "issues")})())
        finally:
            del os.environ["GITHUB_OUTPUT"]
        return dict(line.split("=", 1) for line in out.read_text().splitlines())

    def test_absent_overlay_is_quiet(self):
        self.assertEqual(self.check()["changed"], "false")
        self.assertFalse(fw.SOURCE_BY_KEY["20x-phase4"]["state"].exists())

    def test_new_overlay_reported_in_full(self):
        self.commit({P4: OVERLAY}, "add 20xP4 overlay")
        out = self.check()
        slugs = out["slugs"].split()
        self.assertEqual(len(slugs), 1)
        self.assertTrue(slugs[0].startswith("20x-phase4-"))
        self.assertIn("FedRAMP 20x Phase 4 pilot rules 01:", out["title"])
        rep = fw.load_reports()[0]
        self.assertEqual(rep["source"], "20x-phase4")
        self.assertEqual(rep["from"]["version"], "—")
        self.assertEqual(sorted(r["id"] for r in rep["diff"]["added"]), ["FRD-FPS", "KSI-PIY-DFC"])
        md = fw.render_md(rep)
        self.assertIn("pilot overlay", md.lower())
        self.assertIn("listed as new", md)
        subject, html_body, text = fw.render_email(rep)
        self.assertTrue(subject.startswith("FedRAMP 20x Phase 4 pilot rules 01:"))
        self.assertIn("Phase 4 pilots", text)
        self.assertIn("20x Phase 4 pilot", fw.render_html(rep))
        self.assertTrue((self.tmp / "issues" / f"{rep['slug']}.title").exists())
        self.assertEqual(self.check()["changed"], "false")      # next day, nothing new

    def test_overlay_change_and_main_change_same_day(self):
        self.commit({P4: OVERLAY}, "add overlay")
        self.check()
        main2 = copy.deepcopy(BASE)
        main2["info"]["version"] = "2"
        main2["FRD"]["data"]["all"]["FRD-ACV"]["definition"] = "A vulnerability the provider has decided not to fix."
        p4b = copy.deepcopy(OVERLAY)
        p4b["KSI"]["PIY"]["indicators"]["KSI-PIY-DFC"]["statement"] = "Changes in foreign ownership MUST be detected."
        self.commit({fw.RULES_FILE: main2, P4: p4b}, "both")
        slugs = self.check()["slugs"].split()
        self.assertEqual(len(slugs), 2)
        self.assertFalse(slugs[0].startswith("20x"))       # main file first, its slug unchanged
        self.assertTrue(slugs[1].startswith("20x-phase4-"))

    def test_broken_overlay_does_not_block_main(self):
        self.commit({P4: "{ not json"}, "mid-edit")
        main2 = copy.deepcopy(BASE)
        main2["FRD"]["data"]["all"]["FRD-ACV"]["definition"] = "A vulnerability the provider has decided not to fix."
        self.commit({fw.RULES_FILE: main2}, "main change")
        out = self.check()
        self.assertEqual(len(out["slugs"].split()), 1)
        self.assertFalse(fw.SOURCE_BY_KEY["20x-phase4"]["state"].exists())   # retried tomorrow

    def test_preview_of_unreleased_overlay(self):
        self.run_git(self.up, "checkout", "-q", "-b", "pwx")
        self.commit({P4: OVERLAY}, "add overlay on a branch")
        self.run_git(self.up, "checkout", "-q", "main")
        clone = self.tmp / "clone"
        self.run_git(self.tmp, "clone", "-q", str(self.up), str(clone))
        self.assertEqual(fw.preview_candidates(clone, "origin/main", fw.RULES_FILE), [])
        cands = fw.preview_candidates(clone, "origin/main", P4)
        self.assertEqual([c["branch"] for c in cands], ["pwx"])
        rep = fw.make_report(clone, None, cands[0]["sha"], fw.SOURCE_BY_KEY["20x-phase4"])
        rep["preview"] = {"branch": "pwx", "updated": cands[0]["date"], "url": "x"}
        subject, _, _ = fw.render_email(rep)
        self.assertTrue(subject.startswith("Coming soon: unreleased FedRAMP 20x Phase 4 pilot rules changes"))

    def test_old_reports_still_render(self):
        self.assertIs(fw.source_of({"slug": "2026-12-03"}), fw.SOURCES[0])


if __name__ == "__main__":
    unittest.main()
