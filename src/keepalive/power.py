"""Keep Windows awake while a round runs, so a long round is not cut by sleep."""

import contextlib
import sys
from collections.abc import Callable, Iterator
from contextlib import contextmanager

ES_CONTINUOUS = 0x80000000
ES_SYSTEM_REQUIRED = 0x00000001


def _windows_setter() -> Callable[[int], int] | None:
    if sys.platform != "win32":
        return None
    import ctypes

    # Own DLL instance: setting argtypes on the shared ctypes.windll.kernel32 would leak.
    kernel32 = ctypes.WinDLL("kernel32")
    setter = kernel32.SetThreadExecutionState
    setter.argtypes = [ctypes.c_uint32]
    setter.restype = ctypes.c_uint32
    return setter


@contextmanager
def keep_awake(set_state: Callable[[int], int] | None = None) -> Iterator[None]:
    """Prevent idle sleep for the current thread; the display may still turn off.

    The execution state belongs to the calling thread, so enter and leave in the same one.
    Off Windows, with no set_state given, it does nothing. A refused request (return 0)
    lets the round run unprotected; a failed release never hides the round's own error.
    """
    set_state = set_state or _windows_setter()
    if set_state is None:
        yield
        return
    held = set_state(ES_CONTINUOUS | ES_SYSTEM_REQUIRED) != 0
    try:
        yield
    finally:
        if held:
            with contextlib.suppress(Exception):
                set_state(ES_CONTINUOUS)
