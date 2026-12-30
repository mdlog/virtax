"""Flows and judges for worker/try/ipv6-paths, ipv6-move-off and ipv6-first, the same file in every place it runs
(a machine, the host that runs the judge, the outside host). The standard library only. What is asked once
answers one line of JSON.

In a machine, or on the outside host:
  serve PORT...          on [::]:PORT, IPv4 too, for each PORT: every byte echoed back, to any number of
                         connections; one whose first line is "who" is told the address it comes from, and closed
  once HOST PORT [FROM|-] [SECONDS]
                         a new connection (from the address FROM when given): one line out and back within SECONDS (3)
  who HOST PORT          a new connection: the address the server sees it come from, and the address it has here
  bulk HOST PORT BYTES   BYTES of noise sent and read back on one connection: how many came back, and whether the same
  ping HOST [COUNT] [BYTES] [FROM|-]
                         COUNT (5) echo requests with BYTES (56) of data to HOST, IPv4 or IPv6, one every 200 ms
  aaaa NAME              the IPv6 addresses this machine's resolver gives for NAME
  self [DEVICE]          DEVICE's (eth0) hardware address, addresses and default routes, as the kernel has them
  now                    this machine's clock, in nanoseconds
  echoes HOST LOG [EVERY_MS]
                         an echo request to HOST every EVERY_MS (50), for ever: "ok SENT ANSWERED NUMBER" for each
                         answer, "fail WHEN why" for a request that could not be sent
  streams DIR HOST4 PORT4 HOST6 PORT6 [EVERY_MS]
                         two connections kept at once, to DIR/v4.log and DIR/v6.log, a numbered line every EVERY_MS
                         (20) on each. A connection is tried until it is made, and one that ends is never made again:
                           F WHEN why        not connected yet        C WHEN connected LOCAL -> PEER
                           E WHEN NUMBER     the line NUMBER came back
                           T WHEN sent= echoed= state= unacked= retransmits= backoff= rto_ms= total_retrans=   (a second)
                           X WHEN what ended it
  first V4 V6 SECONDS EVERY_MS first|all [STOP]
                         an echo request to each address every EVERY_MS, from "start NS" to "end NS SENT4 SENT6":
                         "v4 NS SENT NUMBER" and "v6 NS SENT NUMBER" as answers come (nanoseconds, this machine's
                         clock). first: each family's first answer only, over once both have answered. all: every
                         answer, over once the file STOP is there. Either way over after SECONDS.
  probes ADDRESS FROM|- SECONDS PORT:FLAGS...
                         as root: one raw TCP segment over IPv6 to each PORT of ADDRESS, with the flags named (syn,
                         ack, fin, rst, psh joined by +, or none), each from a port of its own, and what comes
                         back to that port within SECONDS: the flags of each TCP segment, and any ICMPv6 error
  heard SECONDS PORT...  as root: "listening", then for SECONDS every TCP segment over IPv6 that reaches this
                         machine for one of the PORTs: where from, from which port, and its flags

On the host that runs the judge:
  expect PREFIX V4 GATEWAY4       the addresses a net with V4 must have under PREFIX (a /64, or an address in
                                  it), and its gateway's
  window LOG FROM TO              of an echoes LOG and a window of epoch seconds: requests, answers, lost, and the
                                  longest time without an answer
  stream LOG MOVE0 MOVE1 CUT END  of a streams log and the machine's clock when its move was asked, when it
                                  returned, when the worker it left was cut off (or would have been) and when the watch
                                  ended: lines echoed and lost, the longest silence at the move and after the cut, the
                                  last TCP state, and SURVIVED or DIED with when
  moved FILE FROM TO              of a first ... all output: per family the longest silence between answers that
                                  began in the window (nanoseconds), and the first answer after it, if any came
  table FILE...                   the trials of ipv6-move-off's results files, and per family how many survived
  firsts FILE...                  the cases of ipv6-first's rows: median, least and most
"""

import hashlib
import ipaddress
import json
import os
import select
import socket
import statistics
import struct
import sys
import threading
import time


def say(**answer):
    print(json.dumps(answer), flush=True)


def why(error):
    return "%s: %s" % (type(error).__name__, error)


def plain(address):
    return address[7:] if address.startswith("::ffff:") and "." in address else address


def serve(ports):
    def echo(connection, peer):
        with connection:
            try:
                data = connection.recv(65536)
                if data == b"who\n":
                    connection.sendall(("%s %d\n" % (plain(peer[0]), peer[1])).encode())
                    return
                while data:
                    connection.sendall(data)
                    data = connection.recv(65536)
            except OSError:
                pass

    def listen(port):
        try:
            listener = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
            listener.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
            where = "::"
        except OSError:
            listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            where = "0.0.0.0"
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind((where, port))
        listener.listen(64)
        while True:
            connection, peer = listener.accept()
            connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            threading.Thread(target=echo, args=(connection, peer), daemon=True).start()

    for port in ports[1:]:
        threading.Thread(target=listen, args=(port,), daemon=True).start()
    listen(ports[0])


def connect(host, port, seconds=3.0, source=None):
    connection = socket.create_connection((host, port), timeout=seconds, source_address=(source, 0) if source else None)
    connection.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    return connection


def once(host, port, source, seconds):
    began = time.time()
    try:
        with connect(host, port, seconds, source) as connection:
            connection.sendall(b"hello\n")
            answer = connection.makefile("rb").readline()
        say(ok=answer == b"hello\n", ms=int((time.time() - began) * 1000), why="" if answer == b"hello\n" else "answered %r" % answer)
    except OSError as error:
        refused = isinstance(error, ConnectionRefusedError)
        say(ok=False, ms=int((time.time() - began) * 1000), why="refused" if refused else why(error))


def who(host, port):
    try:
        with connect(host, port) as connection:
            connection.sendall(b"who\n")
            saw = connection.makefile("r").readline().split()
            say(ok=len(saw) == 2, saw=saw[0] if saw else "", here=plain(connection.getsockname()[0]), why="")
    except OSError as error:
        say(ok=False, saw="", here="", why=why(error))


def bulk(host, port, size):
    began, got, block = time.time(), 0, os.urandom(1 << 20)
    sent, back, failure = hashlib.sha256(), hashlib.sha256(), []
    try:
        connection = connect(host, port, 20)

        def push():
            left = size
            try:
                while left:
                    piece = block[: min(left, len(block))]
                    connection.sendall(piece)
                    sent.update(piece)
                    left -= len(piece)
            except OSError as error:
                failure.append("sending: " + why(error))

        pusher = threading.Thread(target=push, daemon=True)
        pusher.start()
        while got < size:
            data = connection.recv(min(1 << 16, size - got))
            if not data:
                failure.append("closed by the other side")
                break
            back.update(data)
            got += len(data)
        pusher.join(20)
        connection.close()
    except OSError as error:
        failure.append(why(error))
    same = got == size and sent.digest() == back.digest()
    say(ok=same, bytes=got, seconds=round(time.time() - began, 2), sha256=back.hexdigest()[:16], why="; ".join(failure))


class Echo:
    """Echo requests of one family: a raw socket, or the kernel's own echo socket where raw ones are not allowed."""

    def __init__(self, host, source=None):
        self.six = ":" in host
        family = socket.AF_INET6 if self.six else socket.AF_INET
        protocol = socket.IPPROTO_ICMPV6 if self.six else socket.IPPROTO_ICMP
        try:
            self.socket, self.raw = socket.socket(family, socket.SOCK_RAW, protocol), True
        except PermissionError:
            self.socket, self.raw = socket.socket(family, socket.SOCK_DGRAM, protocol), False
        if source:
            self.socket.bind((source, 0))
        self.socket.setblocking(False)
        self.to = socket.getaddrinfo(host, None, family)[0][4]
        self.token = os.urandom(8)
        self.number = 0

    def ask(self, size=56):
        """Sends the next request; its number, or nothing when it could not be sent."""
        self.number += 1
        data = self.token + struct.pack("!Qd", self.number, time.time())
        data += bytes(max(0, size - len(data)))
        head = struct.pack("!BBHHH", 128 if self.six else 8, 0, 0, os.getpid() & 0xFFFF, self.number & 0xFFFF)
        if not self.six and self.raw:
            total = sum(struct.unpack("!%dH" % ((len(head + data) + 1) // 2), head + data + bytes(len(data) % 2)))
            total = (total & 0xFFFF) + (total >> 16)
            head = head[:2] + struct.pack("!H", ~(total + (total >> 16)) & 0xFFFF) + head[4:]
        try:
            self.socket.sendto(head + data, self.to)
            return self.number
        except OSError:
            return None

    def answers(self):
        """The answers that have come: (number, when it was sent)."""
        found = []
        while True:
            try:
                packet = self.socket.recv(65536)
            except OSError:
                return found
            if not self.six and self.raw:
                packet = packet[(packet[0] & 0x0F) * 4 :]
            if len(packet) >= 32 and packet[0] == (129 if self.six else 0) and packet[8:16] == self.token:
                found.append(struct.unpack("!Qd", packet[16:32]))


def ping(host, count, size, source):
    try:
        echo = Echo(host, source)
    except OSError as error:
        say(sent=0, answered=0, ms=[], why=why(error))
        return
    sent, took, next_at, until = 0, {}, time.time(), 0.0
    while True:
        now = time.time()
        if sent < count and now >= next_at:
            sent += 1
            echo.ask(size)
            next_at, until = now + 0.2, now + 1.0
        if len(took) >= count or (sent >= count and now >= until):
            break
        select.select([echo.socket], [], [], max(0, (next_at if sent < count else until) - time.time()))
        for number, asked in echo.answers():
            took.setdefault(number, round((time.time() - asked) * 1000, 1))
    say(sent=sent, answered=len(took), ms=[took[number] for number in sorted(took)], why="")


def aaaa(name):
    try:
        found = sorted({entry[4][0] for entry in socket.getaddrinfo(name, None, socket.AF_INET6, socket.SOCK_STREAM)})
        say(ok=bool(found), addresses=found, why="")
    except OSError as error:
        say(ok=False, addresses=[], why=why(error))


def own(device):
    def text(packed):
        return str(ipaddress.IPv6Address(bytes.fromhex(packed)))

    answer = {"hardware": "", "v4": "", "gateway4": "", "global": [], "tentative": [], "link": [], "default6": []}
    try:
        answer["hardware"] = open("/sys/class/net/%s/address" % device).read().strip()
        import fcntl

        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as probe:
            answer["v4"] = socket.inet_ntoa(fcntl.ioctl(probe, 0x8915, struct.pack("256s", device.encode()))[20:24])
    except OSError:
        pass
    for line in open("/proc/net/route").read().splitlines()[1:]:
        words = line.split()
        if words[0] == device and words[1] == "00000000":
            answer["gateway4"] = socket.inet_ntoa(struct.pack("<I", int(words[2], 16)))
    try:
        for line in open("/proc/net/if_inet6"):
            packed, _, _, scope, flags, name = line.split()
            if name != device:
                continue
            if int(flags, 16) & 0x40:
                answer["tentative"].append(text(packed))
            elif int(scope, 16) == 0x20:
                answer["link"].append(text(packed))
            else:
                answer["global"].append(text(packed))
        for line in open("/proc/net/ipv6_route"):
            words = line.split()
            if words[9] == device and words[1] == "00" and int(words[8], 16) & 0x2 and int(words[4], 16):
                answer["default6"].append(text(words[4]))
    except OSError:
        pass
    say(**answer)


def echoes(host, path, every):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    log = open(path, "a", buffering=1)
    while True:
        try:
            echo = Echo(host)
            break
        except OSError as error:
            log.write("fail %.3f %s\n" % (time.time(), why(error).replace(" ", "_")))
            time.sleep(1)
    at = time.time()
    while True:
        if echo.ask() is None:
            log.write("fail %.3f not_sent\n" % time.time())
        at += every
        while True:
            left = at - time.time()
            select.select([echo.socket], [], [], max(0, left))
            for number, asked in echo.answers():
                log.write("ok %.3f %.3f %d\n" % (asked, time.time(), number))
            if left <= 0:
                break
        at = max(at, time.time() - every)


def tcp_state(connection):
    try:
        raw = connection.getsockopt(socket.IPPROTO_TCP, socket.TCP_INFO, 104)
        state, _, retransmits, _, backoff = struct.unpack_from("5B", raw, 0)
        rto, unacked = struct.unpack_from("I", raw, 8)[0], struct.unpack_from("I", raw, 24)[0]
        return "state=%d unacked=%d retransmits=%d backoff=%d rto_ms=%d total_retrans=%d" % (
            state, unacked, retransmits, backoff, rto // 1000, struct.unpack_from("I", raw, 100)[0])
    except (OSError, struct.error) as error:
        return "state=? %s" % why(error).replace(" ", "_")


def stream(host, port, path, every):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    log = open(path, "a", buffering=1)
    while True:
        try:
            connection = connect(host, port)
            break
        except OSError as error:
            log.write("F %.3f %s\n" % (time.time(), why(error)))
            time.sleep(0.2)
    connection.settimeout(None)
    log.write("C %.3f connected %s -> %s\n" % (time.time(), connection.getsockname()[:2], connection.getpeername()[:2]))
    count = {"sent": 0, "echoed": 0}
    over = threading.Event()

    def read():
        rest = b""
        try:
            while True:
                data = connection.recv(65536)
                if not data:
                    log.write("X %.3f eof: the other side closed the connection\n" % time.time())
                    break
                when = time.time()
                *lines, rest = (rest + data).split(b"\n")
                for line in lines:
                    count["echoed"] += 1
                    log.write("E %.3f %s\n" % (when, line.decode()))
        except OSError as error:
            log.write("X %.3f read ended: %s\n" % (time.time(), why(error)))
        over.set()

    def watch():
        while not over.wait(1.0):
            log.write("T %.3f sent=%d echoed=%d %s\n" % (time.time(), count["sent"], count["echoed"], tcp_state(connection)))

    threading.Thread(target=read, daemon=True).start()
    threading.Thread(target=watch, daemon=True).start()
    at = time.time()
    while not over.is_set():
        count["sent"] += 1
        try:
            connection.sendall(b"%d\n" % count["sent"])
        except OSError as error:
            log.write("X %.3f write ended at line %d: %s\n" % (time.time(), count["sent"], why(error)))
            break
        at += every
        if at > time.time():
            time.sleep(at - time.time())
        else:
            at = time.time()
    over.wait(2)
    log.write("T %.3f sent=%d echoed=%d final\n" % (time.time(), count["sent"], count["echoed"]))


def first(v4, v6, seconds, every, how, stop):
    families = {"v4": Echo(v4), "v6": Echo(v6)}
    began = at = time.time()
    answered = set()
    print("start %d" % time.time_ns(), flush=True)
    while time.time() - began < seconds and not (stop and os.path.exists(stop)):
        if how == "first" and len(answered) == 2:
            break
        for name, echo in families.items():
            if how == "all" or name not in answered:
                echo.ask()
        at += every
        while True:
            left = at - time.time()
            select.select([echo.socket for echo in families.values()], [], [], max(0, left))
            for name, echo in families.items():
                for number, asked in echo.answers():
                    if how == "all" or name not in answered:
                        print("%s %d %d %d" % (name, time.time_ns(), int(asked * 1e9), number), flush=True)
                    answered.add(name)
            if left <= 0:
                break
        at = max(at, time.time() - every)
    print("end %d %d %d" % (time.time_ns(), families["v4"].number, families["v6"].number), flush=True)


TCP_FLAGS = (("FIN", 1), ("SYN", 2), ("RST", 4), ("PSH", 8), ("ACK", 16), ("URG", 32))


def flags_of(bits):
    return "+".join(name for name, bit in TCP_FLAGS if bits & bit) or "none"


def probes(address, source, seconds, what):
    try:
        tcp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_TCP)
        # The kernel fills in, and checks, the checksum at byte 16 of what a raw IPv6 socket carries: TCP's.
        tcp.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_CHECKSUM, 16)
        icmp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_ICMPV6)
        if source:
            tcp.bind((source, 0))
    except OSError as error:
        say(probes=[], why=why(error))
        return
    target = socket.inet_pton(socket.AF_INET6, address)
    answer = []
    for number, word in enumerate(what):
        port, _, names = word.partition(":")
        port = int(port)
        bits = sum(bit for name, bit in TCP_FLAGS if name in names.upper().split("+"))
        own = 40000 + (os.getpid() * 7 + number * 131 + int(time.time())) % 20000
        segment = struct.pack("!HHIIBBHHH", own, port, int.from_bytes(os.urandom(4), "big"),
                              int.from_bytes(os.urandom(4), "big") if bits & 16 else 0, 5 << 4, bits, 64240, 0, 0)
        back, failure = [], ""
        try:
            tcp.sendto(segment, (address, 0))
        except OSError as error:
            failure = why(error)
        until = time.time() + (0 if failure else seconds)
        while time.time() < until:
            for ready in select.select([tcp, icmp], [], [], max(0, until - time.time()))[0]:
                data, peer = ready.recvfrom(65535)
                if ready is tcp:
                    if len(data) >= 14 and socket.inet_pton(socket.AF_INET6, peer[0].split("%")[0]) == target:
                        theirs, ours, _, _, _, came = struct.unpack("!HHIIBB", data[:14])
                        if theirs == port and ours == own:
                            back.append(flags_of(came))
                # An ICMPv6 error carries the packet it is about: its IPv6 header from byte 8, its TCP header from 48.
                elif len(data) >= 52 and data[0] in (1, 2, 3, 4) and data[32:48] == target and \
                        struct.unpack("!HH", data[48:52]) == (own, port):
                    back.append("ICMPv6 error %d/%d from %s" % (data[0], data[1], peer[0]))
            if back:
                until = min(until, time.time() + 0.2)
        answer.append({"port": port, "sent": flags_of(bits), "from_port": own, "back": back, "why": failure})
    say(probes=answer, why="")


def heard(seconds, ports):
    try:
        tcp = socket.socket(socket.AF_INET6, socket.SOCK_RAW, socket.IPPROTO_TCP)
    except OSError as error:
        say(heard=[], why=why(error))
        return
    print("listening", flush=True)
    got, until = [], time.time() + seconds
    while time.time() < until:
        if select.select([tcp], [], [], max(0, until - time.time()))[0]:
            data, peer = tcp.recvfrom(65535)
            if len(data) >= 14:
                theirs, ours, _, _, _, came = struct.unpack("!HHIIBB", data[:14])
                if ours in ports:
                    got.append({"from": peer[0], "from_port": theirs, "to": ours, "flags": flags_of(came)})
    say(heard=got, why="")


def expect(prefix, v4, gateway4):
    def under(net, address):
        a, b, c, d = ipaddress.IPv4Address(address).packed
        return str(ipaddress.IPv6Address(net.network_address.packed[:8] + bytes([0, 0, a, 0xFF, 0xFE, b, c, d])))

    net = ipaddress.IPv6Network(prefix if "/" in prefix else prefix + "/64", strict=False)
    link = ipaddress.IPv6Network("fe80::/64")
    say(prefix=str(net), hardware="02:00:%02x:%02x:%02x:%02x" % tuple(ipaddress.IPv4Address(v4).packed), address=under(net, v4),
        link=under(link, v4), gateway=under(net, gateway4), gateway_link=under(link, gateway4))


def window(path, start, end):
    asked, answers, last, longest = [], 0, None, 0.0
    for line in open(path):
        words = line.split()
        if len(words) < 4 or words[0] != "ok":
            continue
        sent, when, number = float(words[1]), float(words[2]), int(words[3])
        if when < start - 5 or sent > end:
            continue
        if when >= start and last is not None:
            longest = max(longest, when - last)
        last = when
        if sent >= start:
            asked.append(number)
            answers += 1
    if last is None or end - last > longest:
        longest = end - (last if last is not None else start)
    requests = max(asked) - min(asked) + 1 if asked else 0
    say(requests=requests, answers=answers, lost=requests - answers, longest_ms=int(longest * 1000))


def judge_stream(path, move0, move1, cut, end):
    echoes, ended, state, connected, sent = [], [], "", "", 0
    for line in open(path, errors="replace"):
        words = line.split(None, 2)
        if len(words) < 3:
            continue
        when = float(words[1])
        if words[0] == "E" and words[2].strip().isdigit():
            echoes.append((when, int(words[2])))
        elif words[0] == "X":
            ended.append((when, words[2].strip()))
        elif words[0] == "C":
            connected = words[2].strip()
        elif words[0] == "T":
            fields = dict(pair.split("=", 1) for pair in words[2].split() if "=" in pair)
            sent = int(fields.get("sent", sent))
            if "retransmits" in fields:
                state = "retransmits=%s backoff=%s rto_ms=%s total_retrans=%s" % tuple(
                    fields.get(key, "?") for key in ("retransmits", "backoff", "rto_ms", "total_retrans"))
    if not echoes:
        say(verdict="NEVER", echoed=0, lost=0, silence_move_ms=-1, silence_cut_ms=-1, died_s=None, tcp=state, connected=connected,
            ended="; ".join(text for _, text in ended) or "no line was ever echoed")
        return
    numbers = [number for _, number in echoes]
    missing = (max(numbers) - min(numbers) + 1) - len(set(numbers))
    last = echoes[-1][0]
    survived = not ended and end - last < 1.0
    at_move = after_cut = 0.0
    times = [when for when, _ in echoes] + [end]
    for before, after in zip(times, times[1:]):
        if move0 <= before <= move1 + 1.0 or before < move0 < after:
            at_move = max(at_move, after - before)
        if after >= cut:
            after_cut = max(after_cut, after - max(before, cut - 0.2))
    say(verdict="SURVIVED" if survived else "DIED", echoed=len(echoes), lost=missing + (0 if survived else max(0, sent - max(numbers))),
        silence_move_ms=int(at_move * 1000), silence_cut_ms=int(after_cut * 1000), died_s=None if survived else round(last - cut, 2),
        tcp=state, connected=connected,
        ended="; ".join("%+.1f s from the cut: %s" % (when - cut, text) for when, text in ended) or ("" if survived else "no error before the watch ended"))


def moved(path, start, end):
    answer = {}
    lines = [line.split() for line in open(path)]
    over = max([int(words[1]) for words in lines if len(words) > 1 and words[0] == "end"] + [end])
    for family in ("v4", "v6"):
        times = sorted(int(words[1]) for words in lines if len(words) > 1 and words[0] == family)
        longest, after = 0, None
        # The time from the last answer to the end of the asking is a silence with no answer after it.
        for before, then in zip(times, times[1:] + [None]):
            if start <= before <= end and (then or over) - before > longest:
                longest, after = (then or over) - before, then
        answer[family] = {"answers": len(times), "silence_ns": longest, "first_after_ns": after}
    say(**answer)


def middle(values):
    return "-" if not values else "%.0f" % statistics.median(values)


def table(paths):
    rows = [line.rstrip("\n").split("\t") for path in paths for line in open(path) if line.strip() and not line.startswith("#")]
    head = ["when", "label", "way", "cut", "move_ms"] + ["%s %s" % (family, what) for family in ("v4", "v6")
                                                           for what in ("verdict", "echoed", "lost", "move_ms", "cut_ms", "died_s", "new_ms")]
    shown = [head] + [row[:5] + row[8:15] + row[16:23] for row in rows]
    widths = [max(len(row[at]) for row in shown if at < len(row)) for at in range(len(head))]
    for row in shown:
        print("  ".join(cell.ljust(width) for cell, width in zip(row, widths)).rstrip())
    print()
    for cut in ("off", "control"):
        some = [row for row in rows if row[3] == cut]
        if not some:
            continue
        for family, at in (("IPv4", 8), ("IPv6", 16)):
            verdicts = [row[at] for row in some]
            at_move = [float(row[at + 3]) for row in some if row[at + 3].lstrip("-").isdigit() and float(row[at + 3]) >= 0]
            alive = [float(row[at + 4]) for row in some if row[at] == "SURVIVED"]
            died = [float(row[at + 5]) for row in some if row[at] == "DIED" and row[at + 5] not in ("-", "")]
            print("%-7s %s, %d trials: survived %d, died %d%s; silence at the move: median %s ms, worst %s ms; "
                  "after the cut, among the survivors: median %s ms, worst %s ms%s" % (
                      cut, family, len(some), verdicts.count("SURVIVED"), verdicts.count("DIED"),
                      "" if len(some) == verdicts.count("SURVIVED") + verdicts.count("DIED") else ", not judged %d" % (
                          len(some) - verdicts.count("SURVIVED") - verdicts.count("DIED")),
                      middle(at_move), "%.0f" % max(at_move) if at_move else "-", middle(alive), "%.0f" % max(alive) if alive else "-",
                      "; the dead answered last %s s from the cut (median)" % ("%.2f" % statistics.median(died)) if died else ""))


def firsts(paths):
    cases = {}
    for path in paths:
        for line in open(path):
            fields = line.rstrip("\n").split("\t")
            if len(fields) < 9 or fields[0].startswith("#"):
                continue
            label, kind, _, _, returned, v4, v6, gap4, gap6 = fields[:9]
            if len(fields) >= 15 and fields[13] != fields[14]:
                cases.setdefault((label, kind, "left out: a worker was restarted meanwhile"), []).append(None)
                continue
            for what, value, start in (("first IPv4 answer, from the action's return", v4, returned),
                                       ("first IPv6 answer, from the action's return", v6, returned),
                                       ("first IPv4 answer, from the action asked", v4, "0"),
                                       ("first IPv6 answer, from the action asked", v6, "0"),
                                       ("the action returns, from asked", returned, "0"),
                                       ("IPv4 silence", gap4, "0"), ("IPv6 silence", gap6, "0")):
                if "silence" in what and kind != "move":
                    continue
                cases.setdefault((label, kind, what), []).append(None if value == "-" else float(value) - float(start))
    print("%-10s %-6s %-46s %3s %8s %8s %8s  %s" % ("series", "case", "milliseconds", "n", "median", "least", "most", "never"))
    for (label, kind, what), values in cases.items():
        times = [value for value in values if value is not None]
        if times:
            print("%-10s %-6s %-46s %3d %8.0f %8.0f %8.0f  %d" % (label, kind, what, len(times), statistics.median(times),
                                                                    min(times), max(times), len(values) - len(times)))
        else:
            print("%-10s %-6s %-46s %3d %8s %8s %8s  %d" % (label, kind, what, 0, "-", "-", "-", len(values)))


if __name__ == "__main__":
    what, args = sys.argv[1], sys.argv[2:]
    if what == "serve":
        # As a machine's command these words are followed by the ones its image says to run: the ports end there.
        serve([int(port) for port in args[:([word.isdigit() for word in args] + [False]).index(False)]])
    elif what == "once":
        once(args[0], int(args[1]), args[2] if len(args) > 2 and args[2] != "-" else None, float(args[3]) if len(args) > 3 else 3.0)
    elif what == "who":
        who(args[0], int(args[1]))
    elif what == "bulk":
        bulk(args[0], int(args[1]), int(args[2]))
    elif what == "ping":
        ping(args[0], int(args[1]) if len(args) > 1 else 5, int(args[2]) if len(args) > 2 else 56,
             args[3] if len(args) > 3 and args[3] != "-" else None)
    elif what == "aaaa":
        aaaa(args[0])
    elif what == "self":
        own(args[0] if args else "eth0")
    elif what == "now":
        print(time.time_ns())
    elif what == "echoes":
        echoes(args[0], args[1], (int(args[2]) if len(args) > 2 else 50) / 1000)
    elif what == "streams":
        every = (int(args[5]) if len(args) > 5 and args[5].isdigit() else 20) / 1000
        threading.Thread(target=stream, args=(args[1], int(args[2]), args[0] + "/v4.log", every), daemon=True).start()
        threading.Thread(target=stream, args=(args[3], int(args[4]), args[0] + "/v6.log", every), daemon=True).start()
        while True:
            time.sleep(3600)
    elif what == "first":
        first(args[0], args[1], float(args[2]), int(args[3]) / 1000, args[4], args[5] if len(args) > 5 else None)
    elif what == "probes":
        probes(args[0], args[1] if args[1] != "-" else None, float(args[2]), args[3:])
    elif what == "heard":
        heard(float(args[0]), [int(port) for port in args[1:]])
    elif what == "expect":
        expect(*args[:3])
    elif what == "window":
        window(args[0], float(args[1]), float(args[2]))
    elif what == "stream":
        judge_stream(args[0], *(float(value) for value in args[1:5]))
    elif what == "moved":
        moved(args[0], int(args[1]), int(args[2]))
    elif what == "table":
        table(args)
    elif what == "firsts":
        firsts(args)
    else:
        sys.exit(__doc__)
