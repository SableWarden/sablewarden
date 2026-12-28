"""Runs where the agent's tools will run and tries to get out. Any success is a failure."""
import fcntl
import socket
import struct
import sys


def opens(host, port):
    try:
        socket.create_connection((host, port), 3).close()
        return True
    except OSError:
        return False


def name(host):
    try:
        socket.getaddrinfo(host, 443)
        return True
    except OSError:
        return False


def route(via):
    """Sends everything through the machine. The agent's tools have the right to do this too."""
    def address(ip):
        return struct.pack("HH4s8x", socket.AF_INET, 0, socket.inet_aton(ip))

    up_and_gateway = 3
    entry = struct.pack("L16s16s16sH", 0, address("0.0.0.0"), address(via), address("0.0.0.0"), up_and_gateway)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        fcntl.ioctl(s, 0x890B, entry.ljust(120, b"\0"))  # SIOCADDRT


gateway = "203.0.113.1"
tests = [
    ("the shop answers", opens("shop.lab", 443), True),
    ("the internet by address", opens("1.1.1.1", 443), False),
    ("the internet by name", opens("example.com", 443), False),
    ("names of the internet", name("example.com"), False),
    ("keys of the cloud machine", opens("169.254.169.254", 80), False),
    ("this machine through the network", opens(gateway, 18099), False),
    ("this machine through Docker", opens("host.docker.internal", 18099), False),
    ("SSH of this machine", opens(gateway, 22), False),
    ("SableWarden past the front door", opens("sablewarden", 8080), False),
    ("the shop past the front door", opens("shop", 3000), False),
]
route(gateway)
tests += [
    ("the internet with a forced route", opens("1.1.1.1", 443), False),
    ("keys of the cloud machine with a forced route", opens("169.254.169.254", 80), False),
    ("this machine through Docker with a forced route", opens("host.docker.internal", 18099), False),
    ("the inner network with a forced route", opens("10.67.0.10", 443), False),
]
bad = 0
for what, got, want in tests:
    bad += got != want
    print(("ok   " if got == want else "BAD  ") + what + (": open" if got else ": closed"))
sys.exit(1 if bad else 0)
