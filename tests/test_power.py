import sys

import pytest

from keepalive.power import ES_CONTINUOUS, ES_SYSTEM_REQUIRED, keep_awake


def test_keep_awake_sets_then_releases():
    calls = []
    with keep_awake(calls.append):
        assert calls == [ES_CONTINUOUS | ES_SYSTEM_REQUIRED]
    assert calls == [ES_CONTINUOUS | ES_SYSTEM_REQUIRED, ES_CONTINUOUS]


def test_keep_awake_releases_on_exception():
    calls = []
    with pytest.raises(RuntimeError), keep_awake(calls.append):
        raise RuntimeError("boom")
    assert calls[-1] == ES_CONTINUOUS


def test_keep_awake_inert_off_windows(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    ran = []
    with keep_awake():
        ran.append(True)
    assert ran == [True]


def test_keep_awake_does_not_release_when_acquiring_fails():
    calls = []

    def failing(flags):
        calls.append(flags)
        raise OSError("denied")

    ran = []
    with pytest.raises(OSError), keep_awake(failing):
        ran.append(True)
    assert ran == []
    assert calls == [ES_CONTINUOUS | ES_SYSTEM_REQUIRED]


def test_keep_awake_releases_on_keyboard_interrupt():
    calls = []
    with pytest.raises(KeyboardInterrupt), keep_awake(calls.append):
        raise KeyboardInterrupt
    assert calls[-1] == ES_CONTINUOUS


def test_keep_awake_nested_blocks_each_release():
    calls = []
    with keep_awake(calls.append), keep_awake(calls.append):
        pass
    assert calls == [
        ES_CONTINUOUS | ES_SYSTEM_REQUIRED,
        ES_CONTINUOUS | ES_SYSTEM_REQUIRED,
        ES_CONTINUOUS,
        ES_CONTINUOUS,
    ]


def test_keep_awake_can_be_reused_for_successive_blocks():
    calls = []
    for _ in range(3):
        with keep_awake(calls.append):
            pass
    assert calls == [ES_CONTINUOUS | ES_SYSTEM_REQUIRED, ES_CONTINUOUS] * 3


def test_keep_awake_off_windows_still_propagates_exceptions(monkeypatch):
    monkeypatch.setattr(sys, "platform", "linux")
    with pytest.raises(ValueError), keep_awake():
        raise ValueError


def test_release_failure_does_not_hide_the_original_error():
    def set_state(flags):
        if flags == ES_CONTINUOUS:
            raise OSError("release failed")

    with pytest.raises(RuntimeError, match="boom"), keep_awake(set_state):
        raise RuntimeError("boom")
