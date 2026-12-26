#
# Copyright 2016 Hewlett-Packard Development Company, L.P.
#
# SPDX-License-Identifier: Apache-2.0
import ast

import testtools

from bandit.core import blacklisting
from bandit.core import context as b_context


class BlacklistingTests(testtools.TestCase):
    def test_report_issue(self):
        data = {"level": "HIGH", "message": "test {name}", "id": "B000"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("B000", issue_dict["test_id"])
        self.assertEqual("HIGH", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    def test_report_issue_defaults(self):
        data = {"message": "test {name}"}

        issue = blacklisting.report_issue(data, "name")
        issue_dict = issue.as_dict(with_code=False)
        self.assertIsInstance(issue_dict, dict)
        self.assertEqual("LEGACY", issue_dict["test_id"])
        self.assertEqual("MEDIUM", issue_dict["issue_severity"])
        self.assertEqual({}, issue_dict["issue_cwe"])
        self.assertEqual("HIGH", issue_dict["issue_confidence"])
        self.assertEqual("test name", issue_dict["issue_text"])

    @staticmethod
    def _blacklist_issues(code):
        checks = [
            {
                "id": "B403",
                "level": "LOW",
                "qualnames": ["pickle", "dill"],
                "message": "Consider {name}.",
            },
            {
                "id": "B404",
                "level": "LOW",
                "qualnames": ["subprocess"],
                "message": "Consider {name}.",
            },
            {
                "id": "B407",
                "level": "LOW",
                "qualnames": ["xml.dom.expatbuilder"],
                "message": "Consider {name}.",
            },
            {
                "id": "B408",
                "level": "LOW",
                "qualnames": ["xml.dom.minidom"],
                "message": "Consider {name}.",
            },
        ]
        config = {"Import": checks, "ImportFrom": checks}
        node = ast.parse(code).body[0]
        context = b_context.Context({"node": node})
        return blacklisting.blacklist(context, config)

    def test_blacklist_multiple_imports_one_statement(self):
        # Regression test: combining imports on one line used to
        # report only the first matching check, dropping B404 in
        # either source order.
        for code, expected in [
            ("import subprocess, pickle", ["B404", "B403"]),
            ("import pickle, subprocess", ["B403", "B404"]),
        ]:
            with self.subTest(code=code):
                issues = self._blacklist_issues(code)
                self.assertEqual(expected, [issue.test_id for issue in issues])

    def test_blacklist_same_check_multiple_names(self):
        issues = self._blacklist_issues("import pickle, dill")
        self.assertEqual(["B403", "B403"], [i.test_id for i in issues])
        self.assertEqual(["pickle", "dill"], [i.ident for i in issues])

    def test_blacklist_multiple_import_from_names(self):
        issues = self._blacklist_issues(
            "from xml.dom import expatbuilder, minidom"
        )
        self.assertEqual(["B407", "B408"], [i.test_id for i in issues])

    def test_blacklist_same_module_reported_once_per_statement(self):
        # Several attributes of one blacklisted module, a module
        # together with its submodule, and an exact duplicate are
        # each a single module import, not one issue per name.
        for code, expected in [
            ("from pickle import loads, dumps", ["B403"]),
            ("from subprocess import Popen, run", ["B404"]),
            ("import pickle, pickle", ["B403"]),
            (
                "import xml.dom.minidom, xml.dom.minidom.parse",
                ["B408"],
            ),
            (
                "from xml.dom.minidom import parse, parseString",
                ["B408"],
            ),
        ]:
            with self.subTest(code=code):
                issues = self._blacklist_issues(code)
                self.assertEqual(expected, [issue.test_id for issue in issues])

    def test_blacklist_no_matching_imports(self):
        self.assertIsNone(self._blacklist_issues("import os, sys"))
