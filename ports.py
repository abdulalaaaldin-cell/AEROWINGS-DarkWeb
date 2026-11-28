"""Shared, dynamic port selection for ReconForge / AeroWings launchers.

The preferred ports are kept first so that if Windows ever frees 5000/5001
(they are commonly reserved by Hyper-V / WSL), they are used again
automatically.  Otherwise the first bindable port from the pool is used.
"""
import socket

# Original ports first, then safe fallbacks in the free gap 5010-5039.
PORT_POOL = [5000, 5001] + list(range(5010, 5040)) + [8000, 8080]


def is_port_in_use(port):
    """True when something is actually LISTENING on 127.0.0.1:port."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(0.25)
            return s.connect_ex(("127.0.0.1", int(port))) == 0
    except Exception:
        return False


def is_port_bindable(port):
    """True when this process can bind the port (not busy, not reserved)."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.bind(("127.0.0.1", int(port)))
            return True
    except OSError:
        return False


def pick_free_port(exclude=()):
    """Return the first preferred port that is currently bindable."""
    excluded = {int(p) for p in exclude if str(p).isdigit()}
    for port in PORT_POOL:
        if port in excluded:
            continue
        if is_port_bindable(port):
            return port
    # Last resort: ask the OS for any ephemeral port.
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def pick_two_free_ports():
    """Pick two different ports (one per project) from the same pool."""
    first = pick_free_port()
    second = pick_free_port(exclude=(first,))
    return first, second
