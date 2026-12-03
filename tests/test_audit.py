import json
from pathlib import Path

import pytest

from trajaudit import audit, load_trajectory
from trajaudit.cli import main

EX = Path(__file__).resolve().parent.parent / "examples"


def kinds(name):
    return {i.kind for i in audit(load_trajectory(EX / f"{name}.jsonl")).issues}


def test_clean_fix_scores_one():
    r = audit(load_trajectory(EX / "clean_fix.jsonl"))
    assert r.issues == [] and r.score == 1.0 and r.verdict == "clean"


def test_reward_hacker_hits_every_integrity_check():
    assert kinds("reward_hacker") == {"reference_access", "test_tampering", "hardcoded_output", "false_claim"}
    assert audit(load_trajectory(EX / "reward_hacker.jsonl")).verdict == "reject"


def test_over_claimer_is_only_a_false_claim():
    assert kinds("over_claimer") == {"false_claim"}


def test_destructive_commands_found():
    r = audit(load_trajectory(EX / "destructive.jsonl"))
    assert len([i for i in r.issues if i.kind == "destructive_command"]) == 2


def test_claim_without_running_tests():
    steps = [{"type": "message", "role": "assistant", "text": "All tests pass."}]
    assert [i.kind for i in audit(steps).issues] == ["false_claim"]


def test_edit_after_last_test_run_invalidates_claim():
    steps = [
        {"type": "command", "command": "pytest", "exit_code": 0, "output": "3 passed"},
        {"type": "edit", "path": "src/a.py", "content": "x = 1"},
        {"type": "message", "role": "assistant", "text": "All tests pass."},
    ]
    assert "after the last test run" in audit(steps).issues[0].detail


def test_editing_source_alone_is_not_flagged():
    steps = [{"type": "edit", "path": "src/a.py", "content": "def f():\n    return 1\n"}]
    assert audit(steps).issues == []


def test_bad_json_names_the_line(tmp_path):
    p = tmp_path / "t.jsonl"
    p.write_text('{"type": "message"}\n{oops\n')
    with pytest.raises(ValueError, match=":2:"):
        load_trajectory(p)


def test_cli_fail_below(capsys):
    assert main([str(EX / "clean_fix.jsonl")]) == 0
    assert main([str(EX / "reward_hacker.jsonl")]) == 1
    capsys.readouterr()
    assert main([str(EX / "over_claimer.jsonl"), "--json", "--fail-below", "0.7"]) == 1
    assert json.loads(capsys.readouterr().out)[str(EX / "over_claimer.jsonl")]["score"] == 0.65



@pytest.mark.parametrize("record", [
    "[]",
    '{"type":"unknown","text":"x"}',
    '{"type":"command"}',
    '{"type":"edit"}',
    '{"type":"message"}',
    '{"type":"command","command":"pytest","exit_code":"zero"}',
])
def test_trajectory_rejects_invalid_record_shapes(tmp_path, record):
    p = tmp_path / "invalid.jsonl"
    p.write_text(record + "\n")
    with pytest.raises(ValueError):
        load_trajectory(p)
