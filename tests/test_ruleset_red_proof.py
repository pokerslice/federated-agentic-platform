"""Deliberately red: proves protect-main blocks a PR whose quality check fails (WI#38).

Never merged; the PR is closed and the branch deleted once the block is recorded.
"""

import os


def test_ruleset_red_proof():
    assert False, "deliberately red (WI#38 ruleset proof)"
