# Copyright (C) 2015, Wazuh Inc.
# SPDX-License-Identifier: GPL-2.0-only

import contextlib
import io
import unittest
from unittest.mock import Mock, patch

import runtests


DECODED = "**Phase 2: Completed decoding.\n\tname: 'sshd'\n"
FILTERED = ("**Phase 3: Completed filtering (rules).\n"
            "\tid: '5760'\n\tlevel: '5'\n"
            "\tdescription: 'sshd: authentication failed.'\n")


class FailureReportingTests(unittest.TestCase):
    def gather(self, output):
        return runtests.gather_failed_test_data(
            output, '10', '5763', 'sshd', 'regression', 'log 1 pass')

    def test_complete_output_preserves_actual_and_expected_fields(self):
        result = self.gather(DECODED + FILTERED)
        self.assertEqual(result['actual_decoder'], 'sshd')
        self.assertEqual(result['actual_rule'], '5760')
        self.assertEqual(result['actual_level'], '5')
        self.assertEqual(result['description'], 'sshd: authentication failed.')
        self.assertEqual(result['expected_rule'], '5763')
        self.assertEqual(result['expected_level'], '10')

    def test_no_decoder_output(self):
        result = self.gather('No decoder matched.')
        self.assertEqual(result['actual_decoder'], '')
        self.assertEqual(result['actual_rule'], '')

    def test_missing_decoder_metadata(self):
        for output in ('', 'ERROR: Unable to connect to logtest.',
                       '**Phase 2: Completed decoding.\n'):
            with self.subTest(output=output):
                result = self.gather(output)
                self.assertEqual(result['actual_decoder'], '')
                self.assertEqual(result['actual_rule'], '')

    def test_decoding_without_filtering(self):
        result = self.gather(DECODED)
        self.assertEqual(result['actual_decoder'], 'sshd')
        self.assertEqual(result['actual_rule'], '')

    def test_incomplete_filtering_metadata(self):
        result = self.gather(DECODED + '**Phase 3: Completed filtering (rules).\n')
        self.assertEqual(result['actual_decoder'], 'sshd')
        for field in ('actual_rule', 'actual_level', 'description'):
            self.assertEqual(result[field], '')

    def test_runner_records_failure_and_continues(self):
        failed = Mock(returncode=1)
        failed.communicate.return_value = ('ERROR: Unable to connect to logtest.', None)
        passed = Mock(returncode=0)
        passed.communicate.return_value = (DECODED + FILTERED, None)
        tester = runtests.OssecTester('/unused')
        with patch.object(runtests.subprocess, 'Popen', side_effect=[failed, passed]), \
                contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(tester.runTest('log', '5763', '10', 'sshd', 'first', 'log 1 pass'), 'failed')
            self.assertEqual(tester.runTest('log', '5760', '5', 'sshd', 'next', 'log 1 pass'), 'passed')
            tester.print_results()
        self.assertIn("ERROR: Unable to connect to logtest.", output.getvalue())
        self.assertTrue(tester._error)
        self.assertEqual(len(tester._failed_tests), 1)
        self.assertEqual(tester._failed_tests[0]['section'], 'first')


if __name__ == '__main__':
    unittest.main()
