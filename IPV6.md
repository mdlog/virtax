# IPv6 for machines

The README's list of what comes next has the line "IPv6 for machines". This branch is that line, built on release `v0.1.27`: every machine has an IPv6 address beside its IPv4 one, on every worker, under the isolation the IPv4 datapath already gives, and the cluster keeps nothing new for it.

It also gives machines one thing IPv4 does not have here. **A connection a machine opened to the outside survives the loss of the worker the machine was moved from.**

| One machine, two outbound TCP streams at once (a line every 20 ms each), moved live to the other worker; the worker it left is powered off 2 s later; watched 60 s | survived | longest silence |
|---|---|---|
| IPv6, `direct` | **30 of 30**, no line lost in any | 1.65 s at the move (median 0.17 s); 0.52 s after the power-off (median 0.03 s) |
| IPv4, the same machine and the same move | **0 of 30** | never answers again |

Over IPv4 an open flow to the outside is translated on the worker where it began, and after a move it is sent on through that worker: when that worker goes, the flow goes with it. Over IPv6 in `direct` mode a machine's address is its own on every worker and nothing about an open flow lives in a worker that the next one cannot rebuild, so there is nothing to send on and nothing to lose.

The trial, live, with the rest of what a machine gets, in two and a half minutes: [youtu.be/mNx1CaBcV4Y](https://youtu.be/mNx1CaBcV4Y).

## What a machine sees

```
$ vx machine exec a -- ip -6 addr show dev eth0
    inet6 fd00:77::aff:fe40:2/64 scope global dynamic        # the cluster's prefix + its IPv4 address 10.64.0.2
    inet6 fe80::aff:fe40:2/64 scope link
$ vx machine exec a -- ip -6 route
    default via fe80::aff:fe40:1 dev eth0                     # the gateway, the same on every worker
$ vx machine exec a -- ping -6 -c 3 b                         # b is on another worker; its name answers AAAA
    3 packets transmitted, 3 packets received, 0% packet loss
$ vx machine exec a -- wget -qO- 'http://[fd00:99::1]/'        # the outside, `direct`
    you asked [fd00:99::1]:80/ and I see you as [fd00:77::aff:fe40:2]:42426
```

A machine has both addresses the moment it runs: `vx machine create` returns after the first IPv6 answer, and a fork answers over IPv6 0.21 s after it was asked for, as over IPv4 (see [Measurements](#measurements)).

## Turning it on

Four arguments of `virtax-worker`, the same on every worker:

```
--ipv6-prefix fd5a:172b:1::/64        the first 64 bits of every machine's address; with none, machines have IPv4 alone
--ipv6-outside nat|direct             how machines reach the outside (default nat)
--ipv6-card eth1                      the card IPv6 leaves by, when it is not the --outside card
--ipv6-never 2001:db8:aa::/48         a block no machine reaches over IPv6; repeat it for each (up to 255)
```

or the same four keys in the cluster's file for `virtax-install` (`ipv6_prefix`, `ipv6_outside`, `ipv6_card`, `ipv6_never`; `installer/cluster.example.toml` says what each does). `virtax-install` refuses to write them until every node runs a release that knows them, so that a worker never meets an argument it does not know.

- **`nat`**: any /64 of your own, such as a unique local one. Machines leave under the worker's IPv6 address, as they do over IPv4. Nothing outside needs to know of the prefix.
- **`--ipv6-never`**: the cluster names its nodes by IPv4 alone, so it cannot know their IPv6 addresses. Name here the blocks your nodes and your own network sit in. The worker adds on its own the /64 of each address its card holds and the block a cloud answers its instances from (`fd00:ec2::/32`: the metadata service, which over IPv4 is refused at 169.254.169.254).
- **`direct`**: the prefix is the /64 of the link the workers' card is on (what a hoster gives a server's link, or a home network's prefix). Each worker answers that link's neighbour discovery for the machines it runs, a machine leaves and is reached under its own address, and of what the outside opens only a machine's public ports are let in: `vx port allocate ... --to M:eth0:8080` opens `[M's address]:8080` and nothing else, and releasing the port closes it.

To try it on a running `v0.1.27` cluster without a new release: build this branch (`./setup`, then `./check`, or `release/build`), put its `virtax-worker` and guest init library in place of the release's on each worker, and add the arguments to `VIRTAX_WORKER_ARGS` in `/etc/virtax/worker.env`. That is how the two labs below were run. The control and ingress nodes stay as they are: nothing about IPv6 is in the cluster's state or its API.

**What the host's kernel must have** beyond what `v0.1.27` asks of it: nothing of its own kind. The programs use the hooks and helpers the IPv4 ones use, with the route lookup for IPv6; the host's side uses nftables with connection tracking and masquerade for IPv6, the kernel's answering for neighbours (`proxy_ndp`) in `direct`, and forwarding for one device alone from 6.17 on (before it, forwarding for the whole host, which `virtax-install` turns on). A read-only look at a boxd machine's kernel (`6.18.0-boxd6`, 30 Dec) found all of it there; the one thing missing was `nf_conntrack_netlink`, which `v0.1.27` itself needs.

## How it is built

**No new state.** A machine's hardware address is already `02:00:` + its IPv4 address. Its IPv6 addresses are the ones a Linux guest makes of that card by itself (modified EUI-64): `10.64.0.2` is `fe80::aff:fe40:2` on its link and `PREFIX::aff:fe40:2` beyond it. So a worker knows every machine's IPv6 address from the maps it already has, a machine keeps its address on whichever worker it runs, and a name of a network answers AAAA from the same record that answers A (`worker/network/maps/src/v6.rs`, `worker/bin/src/dns.rs`).

**Three programs of their own, and the IPv4 programs untouched.** `at_the_machine_v6` (each tap), `from_this_host_v6` (`virtax-net0`) and `from_other_hosts_v6` (the tunnel) are attached first on the hooks the IPv4 programs are on, and pass every frame that is not IPv6 on to them. The six IPv4 programs are instruction for instruction those of `v0.1.27`; they still drop IPv6, so a worker without the new programs, or with IPv6 off, fails closed. What the new programs are told is in a map of their own (`VIRTAX_CONFIG6`).

**Neighbour discovery ends at the tap.** There is no link between machines to discover. A machine that asks for a router from its own link-local address is answered with one advertisement, made once by the worker and the same for every machine of the cluster: the gateway as router, the prefix to make an address of but not on the link, and the machines' MTU. A machine that asks who has an address is told the gateway has it, whatever the address, except its own, which is never answered: no machine learns which addresses are taken. Everything else of neighbour discovery a machine sends, and everything it sends to a group, is dropped (`worker/ebpf/src/ndp.rs`).

**A machine sends from its own address only**, and reaches only machines of its own network: on this worker by its tap, on another through the tunnel the IPv4 packets take, wrapped the same way. What arrives from the tunnel is taken only if a worker wrapped it, as from a machine for a machine of one network, and is sent on at most once (`machine6.rs`, `from_other_hosts6.rs`).

**The outside is the host's routes' to say, and the programs' to refuse.** What a machine sends beyond the prefix leaves only if the host's own routes take it out by the outside card through a router (`bpf_fib_lookup`): never to an address of the host, never to a neighbour on the card's own link, never by another card. Nor does it leave for a block the worker names in a map of prefixes (`VIRTAX_NEVER6`): what the operator lists, the /64 of each address the card holds, and the block a cloud answers its instances from. Nor for an IPv4 address written as an IPv6 one, a translator's prefix included: a machine has IPv4 for those. A network's egress rules decide as they do for IPv4, and fail closed where they cannot decide: a rule for IPv4 addresses lets nothing out over IPv6, and under rules a packet whose ports cannot be read (an extension header, a fragment) does not leave (`outside6.rs`, `egress6.rs`).

**`nat`** is one table of the host's firewall: masquerade on the way out, and towards machines only what answers them. **`direct`** is a route and a neighbour entry per machine the worker runs, an unsolicited neighbour advertisement the moment a machine arrives (start, wake, move), so that the link's router sends to the new worker at once, and a table that lets in: what answers a machine, TCP segments that carry ACK or RST (they open nothing), and new connections to a public port (`worker/network/src/outside.rs`, `announce.rs`). The host's own settings are changed as little as the kernel allows: forwarding is turned on for the worker's device and the card alone where the kernel can (6.17 on), and a host that has its IPv6 router from the router's advertisements is not made to lose it (`system.rs`).

**The guest's init** takes the wait out: no duplicate address detection on a link with no neighbours, no delay before asking for a router, and after a fork one question to the kernel that makes it notice the link is up at once instead of up to a second later (`guest/init/src/nets/mod.rs`).

**A router that is not forgotten.** A guest keeps its router for eighteen hours after an advertisement. The worker advertises again every ten minutes to the machines that asked it, and a machine that arrived from another worker never asks: the worker asks it instead, for the link-local address it must have, and its answer notes it as one to advertise to (`ndp.rs`, `advertise.rs`).

## Isolation

`worker/network/tests/v6.rs` holds the claims as a table and the tests that show each; `v6 isolation --nocapture` prints it.

| Claim | Tests |
|---|---|
| A machine sends only from its own address, on its link and beyond it | 4 |
| A machine reaches no machine of another network, here or on another worker | 2 |
| No machine is a router to its neighbours | 2 |
| No machine answers for another's address, nor learns which addresses are taken | 4 |
| A machine reaches no address of the host, and no node on the outside card's link | 7 |
| A machine reaches no node and nothing of the operator's own network over IPv6, whatever route leads there | 4 |
| A machine opens nothing to the worker at the gateway's address | 1 |
| A net's egress rules decide what leaves, and a rule for IPv4 addresses lets out nothing | 6 |
| Nothing from the host's side bears a machine's address, whatever else under the prefix is the outside's, and the host reaches only machines here | 4 |
| Only what a worker wrapped is taken from the tunnel | 2 |
| Only what was wrapped as from a machine for a machine is taken | 2 |
| A packet is sent on once, and never round | 2 |
| With IPv6 off, and for every frame that is not IPv6, the programs before decide as they did | 2 |

**Read by someone who did not write it.** Before the long runs, a reviewer who had built none of it read the datapath to break these claims. Eight lines of attack held (a forged source, another network, the link's neighbour discovery, the host's addresses, egress by extension header or fragment, opening a port that is not public, the tunnel, state and amplification). Four findings came back, and three were closed the same day:

| Finding | What was done |
|---|---|
| Over IPv6 a machine reached other nodes and the cloud's metadata service wherever the host reaches them through the card's router; over IPv4 both are refused | The map `VIRTAX_NEVER6` and `--ipv6-never` (above); the sixth row of the table |
| In `direct`, the rule that lets a flow go on without a tracked connection told an outsider which ports that are not public listen: a segment with only FIN was answered by a closed port and not by a listening one | The rule passes only a segment that carries ACK or RST, which a closed port and a listening one answer alike. `ipv6-paths` sends the four kinds of segment from outside and judges that the answers are the same |
| A rule that denies an IPv4 block was walked around through a translator's prefix (`64:ff9b::/96`) once the rules allowed every address | Both translators' prefixes are never sent outside: a machine has IPv4 |
| The host forwards IPv6 between its own cards without a rule of the worker's | Left as it is over IPv4, and said under [Limits](#limits) |

On a running cluster `worker/try/ipv6-paths` judges the same from outside the programs, with three machines on two workers and a host beyond the router: in `direct` 41 claims hold and none fails; in `nat` 32 hold, none fails, and one is not judged (nothing is let in from outside in `nat`).

## Tests

- `worker/network/tests/v6.rs`: 61 tests of the three programs against a real kernel, passing on 6.8.0-155, 6.17.0-42, 6.18.66 and 7.0.0-56. The programs load on each; their instruction counts are kept per kernel in `tests/loads.kept` beside the IPv4 ones, which did not change.
- The worker's side in namespaces with a real kernel: the firewall tables of both modes, the routes and neighbour entries, the frames the worker sends, connection tracking for both families (`worker/network/src/tests/ipv6.rs`, `conntrack_tests.rs`).
- Names, the installer's keys and its host settings, the guest's init: unit tests beside the code.
- The worker's own suite and the installer's ran in the build container: every test that concerns IPv6 passes; 8 timing tests of the worker failed with the desktop under load and passed alone, and 3 tests of the installer need an `ssh` binary the container lacks.
- `worker/try/ipv6-flows-test`: the judges of the three proof scripts, 19 cases without a cluster, in `check`.
- The project's whole `./check`, in a fresh Ubuntu machine (kernel 7.0.0-56, 8 processors, 20 GB): not run to its end. On aebdc52b8, which only this paragraph comes after, every step before the workspace's tests passed: the release's and the rollout's own tests, the format checks, clippy on the three eBPF crates, the console and both SDKs, the build, and clippy over the workspace for Linux, macOS and Windows. The workspace's tests (`cargo test --workspace`) were then run whole, apart from the check, on 12fd70f9c (the commits after it change only this file, the README and the kept runs): 317 suites passed and none failed. What the check does after them was not run: the storage engine over a bucket, the tests as root, every program loaded in the stock 6.8, 6.17 and 7.0 kernels by the check's own machines (for this branch's three programs on those kernels, see the first line above), the vmm on KVM, the release-profile tests and the arm64 build. The check itself was stopped by hand 153 suites into its tests, none failed, when the desktop was needed for other work.
  Four tries before that stopped at the machine, and with the machine changed the same tests passed. In 8 GB the check was killed for lack of memory. Under a umask of 002 the gateway's `scp` tests fail: they expect modes 644 and 755. With temporary files on a slow disk the ingress's `learning` test fails: it allows two seconds and syncs 4,129 times on the way (on that disk it failed 6 times of 6 on `v0.1.27` as shipped, and passed 6 of 6 with `/tmp` in memory). And Ubuntu's AppArmor setting `kernel.apparmor_restrict_unprivileged_userns=1` fails 28 of the guest init's tests that run in a namespace of their own (`unshare: write failed /proc/self/uid_map: Operation not permitted`).

## Measurements

Two labs of QEMU/KVM nodes on one desktop (Ryzen 9 5950X), nodes on kernel 7.0, guests on 6.18.66. Lab 2 is three nodes: two workers, and an ingress node that is also the router of the workers' link, with an outside host behind it. What the scripts wrote is in [`worker/try/ipv6-runs/`](worker/try/ipv6-runs/), unchanged.

**A move, then the old worker's power cut** (`worker/try/ipv6-move-off`, lab 2 in `direct`, the lines its table ends with):

```
off     IPv4, 30 trials: survived 0, died 30; silence at the move: median 161 ms, worst 1654 ms; after the cut, among the survivors: median - ms, worst - ms; the dead answered last 0.00 s from the cut (median)
off     IPv6, 30 trials: survived 30, died 0; silence at the move: median 166 ms, worst 1649 ms; after the cut, among the survivors: median 26 ms, worst 523 ms
control IPv4, 5 trials: survived 5, died 0; silence at the move: median 119 ms, worst 125 ms; after the cut, among the survivors: median 22 ms, worst 25 ms
control IPv6, 5 trials: survived 5, died 0; silence at the move: median 122 ms, worst 130 ms; after the cut, among the survivors: median 25 ms, worst 27 ms
```

Each IPv4 stream lost about 3,000 lines, all it sent after the cut; no IPv6 stream lost one. The worst silence at a move (1.65 s, both families) is the one trial whose move took 6.6 s. No trial was set aside.

**The first answer, by family** (`worker/try/ipv6-first`, 20 turns, milliseconds from the action's return to the first answer, median, least to most):

| | IPv4 | IPv6 |
|---|---|---|
| a new machine | -657 (-732 to -537) | -657 (-733 to -538) |
| a fork | -22 (-33 to 6) | -20 (-32 to 25) |
| a live move (silence) | 44 (28 to 1026) | 46 (28 to 1026) |
| a wake on the other worker | 3 (-7 to 12) | 4 (-6 to 14) |

A machine answers over IPv6 when it answers over IPv4. That run ended in the script's FAIL, and not for IPv6: the cluster called off 2 of its 20 moves ("worker-1 did not read the disks up to where they were let go within the 1 s it may be held still"). The machine went on where it was, silent 1.03 s in both families alike. The disks' hand-over is the release's code, which this branch does not touch, and the 35 moves of the trials above (all from worker-1 to worker-0) and those of `ipv6-paths` saw none.

**What calls a move off with that line: the loss of the opening segment of a call made while the machine is held. The calls are the release's, and this lab's link loses frames. It is shown by dropping the segment, and it was caught once as it happened. That the four moves above lost that segment is not shown.** A control ran the same turn up to its move (a fresh machine, a point and a fork made and removed, a live move to worker-1 and back, IPv4 traffic only) on the same two workers, five times:

| | moves to worker-1 called off with that line | moves back to worker-0 called off with it |
|---|---|---|
| release `v0.1.27` as shipped | 0 of 20 | 0 of 20 |
| this build, `direct` | 2 of 22 | 0 of 20 |
| this build's code, with log lines added on the hand-over | 0 of 60 | 0 of 60 |
| the same, every opening segment of the workers' port captured | 1 of 147 | 0 of 143 |
| this build, `direct`, captured the same way | 0 of 100 | 0 of 99 |

With the run above, this build's code has called off 5 of 349 moves to worker-1 with that line, none of 322 moves back, and the release none of 20 either way, which is too few moves to tell at such a rate. The runs of the same code differ among themselves (4 of 42 in the first two, 1 of 307 in the three after) far more than this build's and the release's do, so the count does not follow the build.

What the hold does, read in the release's code and seen in a capture: while a machine is held still, the worker it leaves makes two calls to the worker it moves to, each on a connection opened for that call. One sends the machine's packets there, 0.5 to 1.6 ms after the hold begins; the other asks that worker to read the disks up to where they were let go, 3 to 7 ms after the hold begins (`worker/bin/src/work/redirect.rs` and `work/disks.rs` take a new client each, and `watched_tcp_channel` in `program/src/lib.rs` connects when it is first called). A machine may be held 1 s. A kernel sends a SYN that got no answer again after 1 s. So a hold whose call loses its opening segment cannot end in time, whatever both workers do.

Shown by dropping it. A rule at worker-1's node dropped one in five of the SYNs worker-0 sent to the workers' port (in one run one in two), first under this build's code with the log lines, then under the release as shipped (`--outside` alone, the release's guest init):

| the segment lost | this build's code | release as shipped | the line the move is called off with |
|---|---|---|---|
| the SYN of the call for the disks | 6 of 6 called off | 2 of 2 called off | "worker-1 did not read the disks up to where they were let go within the 1 s it may be held still": the line of the four above |
| the SYN of the call that sends the packets, in the hold | 4 of 4 called off | 1 of 1 called off | "worker-1 did not take the machine's packets within the 999 ms the machine may still be held still" |
| SYNs of other calls only, before the hold or after the switch is agreed | 17 done, about a second later for each one lost; 1 called off before it was held | 1 done; 1 called off before it was held | for those two, which lost one SYN twice: "round 0 of the machine's memory did not reach worker-1 … no connection was made within 2s" |

In the eight of the first line the leaving worker asked for the disks on time and the other worker logged nothing for that second, as in the four.

And this lab loses frames. Its two nodes are two emulators on one desktop, joined by a pair of UDP sockets, which drops a frame when the reading side's buffer is full: in 20 minutes of the 60-turn run the desktop's kernel counted 15,201 frames dropped towards worker-1's node and 277,666 towards worker-0's, and in 15 of the 46 moves to worker-1 it counted, frames were dropped within 50 ms of the hand-over. None of them was a SYN that time: no SYN was sent twice in that run, and no move was called off.

Why only towards worker-1: the captures of that run show which frames fall beside the hand-over's SYN. Worker-0's node puts the first of the machine's last on the link just ahead of its SYN (85 frames in the half millisecond before it, at the median; worker-1's node, when it is the one that gives, 36), and a frame was lost within 2 ms of the SYN in at least 13 of the 60 moves to worker-1 and in 1 of the 60 moves back. The frames dropped towards worker-0's node fall earlier, in the rounds of a move back (148 MB a move, against 2.6 MB towards worker-1), where they cost segments sent again and no more.

Caught once as it happened. The same loop ran again with every opening and closing segment of the workers' port captured at both nodes and the desktop's count of dropped frames read every 50 ms: 150 turns on this build's code with the log lines, then 100 turns on this build as it is. In the first, one move to worker-1 of 147 was called off with the line of the four. The SYN of its call for the disks left worker-0's node 8.7 ms after the hold began and never came to worker-1's node; the desktop counted 26 frames dropped towards that node in the 50 ms around it; worker-0's kernel sent the SYN again 1,022 ms after the first, about 30 ms after the move was called off, and that one was answered within a millisecond. It was the one SYN sent twice among the 4,340 connections of that run. In the second run none of 100 moves to worker-1 was called off with that line.

Those two runs shared the desktop with the project's `./check` in another virtual machine (load 20 to 80), and under it the lab called moves off in two more ways. Fifteen of the 489 moves were given up before the machine was held, with the release's line "its rounds cannot close: it writes 6 MB/s at share 0.10 against 9 MB/s carried": the link then carried a machine's memory no faster than the machine wrote it. And one move to worker-1, on this build as it is, was called off while held with "worker-1 did not take the last of the machine within the 1 s it may be held still". Three of the eight parts of its last carried pages: two were laid at worker-1 within 25 ms of the hold, and the third, 225,280 bytes, 1.01 s after them, within some 30 ms of the move being called off. No SYN of that move went unanswered, worker-0's kernel counted no segment sent again in that second, and the desktop counted no frame dropped. What held that part back is not found. The release reads each part of the last on a thread of its own because, as its code says, "a read may wait on the disk (a page put away)" (`work/straight.rs`), and this lab's disks are files on one spinning disk that the check was writing to; that such a read is what waited here is not shown. The code that sends the last and the code that takes it are the release's (`work/switch.rs`, `work/straight.rs`), which this branch does not touch.

What is not shown: that the four moves called off first lost that segment. No capture ran then. It is what fits them (the same line, the same silent second on the worker moved to), and the one move called off with that line since did lose it. Nothing else was found: in the 60 turns with the log lines the worker moved to took every call within 0.2 ms and answered within about 6 ms, and its view of the cluster was never behind the position the call names. What does not fit is how often: 4 of 42 moves then, 1 of 307 since, with the same code on the same two workers over the same link.

None of this is IPv6's. The two calls, their connections and the limit are the release's, `main` has them the same (31cb8ea82, 31 December, past `v0.1.28`), this branch changes none of those files, and the control's traffic was IPv4 only. What it means for a cluster: where the network between two workers can lose a segment, a live move is called off when the one lost is the opening segment of one of the hold's two calls; the machine goes on where it was after a second of silence, and the move can be asked again.

**Throughput** between two machines on the two workers, one iperf3 TCP stream for 10 s, Mbit/s at the receiver, three runs: IPv4 1,472 / 1,688 / 1,663 one way and 1,046 / 1,038 / 1,097 the other; IPv6 1,747 / 1,475 / 1,624 and 1,053 / 1,096 / 1,080. Level within what the runs differ by among themselves, in a lab of nested virtual machines that retransmits thousands of segments a run in both families.

**After a move a machine hears of its router again**: on a worker that sees it for the first time, a neighbour solicitation within 15 s and a router advertisement 42 s after the move; on a worker that had it before, an advertisement 14 s after (`advertisement-after-move.tsv`).

Seconds from an action to the machine's first answer, median (least to most), n = 20 each:

| Guest init | fork: IPv6 | fork: IPv4 | new machine: IPv6, counted from `create` returning |
|---|---|---|---|
| release `v0.1.27` (IPv6 by the kernel's defaults) | 4.30 (3.41 to 5.07) | 0.23 (0.13 to 0.44) | 3.03 (2.25 to 3.83) |
| this branch | 0.21 (0.15 to 0.27) | 0.21 (0.15 to 0.25) | -0.06 (-0.08 to -0.03) |

What a frame pays for the programs, as the kernel times one run (`BPF_PROG_TEST_RUN`, 1,000,000 runs, three times, on the lab's kernel 7.0 with the JIT on): an IPv4 frame from a machine pays 26 to 27 ns for the IPv6 program standing in front of the IPv4 one, about 4% of what the IPv4 program itself takes for that frame (620 to 661 ns). A TCP segment between two machines of one worker takes the IPv6 program 421 to 443 ns and the IPv4 program 502 to 531 ns. These are the programs alone on one warm processor: not the redirect, the tap, the host or the tunnel.

## Limits

- **`nat`**: an open flow does not survive a move, since it left under the address of the worker it began on. Use `direct` where that matters.
- **`direct`, what is let in without a tracked connection**: a TCP segment that carries ACK or RST reaches a machine from outside. That is what lets a flow go on at a worker whose connection tracking never saw it begin; it also lets an outsider send such segments to a machine, which answers one with ACK by a reset, from a closed port and a listening one alike. No connection is opened that way, and nothing is learned of what listens. Answers over UDP and ICMP reach a moved machine once it has spoken first on the new worker.
- **`direct`, which addresses are taken** shows from outside: the link's router answers "unreachable" for an address no machine holds, and a machine answers as above. On the machines' own link nothing shows it (the table's fourth row).
- **Rules name IPv4 blocks.** Over IPv6 a net's rules count only where they speak of every address, so a net held to a list of IPv4 blocks sends nothing over IPv6, and a net that denies some IPv4 blocks and allows the rest reaches the same services at their IPv6 addresses. `--ipv6-never` is the one list of IPv6 blocks, and it is the cluster's, not a net's.
- **Nodes are named by the operator.** With no `--ipv6-never`, a node in another subnet than the worker's card is reached by a machine like any outside address.
- **The host is a router over IPv6 as it is over IPv4.** Forwarding is on for the worker's device and its card (for the whole host before 6.17), and the worker's rules speak only of what goes to machines: what the card brings for another of the host's networks is passed on if the host has a route, as IPv4 already is. In `direct` those rules are also the one guard of ports that are not public: if another tool empties the host's rule set, the worker writes its table again at its next look, within 30 s.
- **`direct` needs the prefix on the card's own link.** A prefix routed to the workers, with each machine's address announced to the router, is not built.
- **The card's own link is not the machines'.** A machine reaches nothing on that link but through its router, and a neighbour on that link cannot hold a connection with a machine, a public port included: the machine's answer does not leave. Callers come through the router, or over IPv4 through the ingress nodes.
- **Public ports over IPv6 exist in `direct` alone**, at the machine's own address. The ingress nodes' addresses and names are IPv4 as before.
- **The host** reaches over IPv6 only the machines it runs.
- **Networks connected to a routed network of your own** have IPv4 alone: IPv6 frames from their nets are dropped at the tap.
- **A guest that makes its address another way** (temporary or stable-privacy addresses, as some distributions set for images that boot their own init) sends from an address that is not its own in the plan, and is dropped. Machines under virtax's init always follow the plan.
- **The machines' MTU** is the constant IPv4 uses (1450).
- **A live move is called off when a call of its hold loses its opening segment**: the release opens a connection for each of the two calls it makes while a machine is held still, a kernel sends a lost SYN again after 1 s, and 1 s is all a machine may be held. Seen 5 times in 349 moves towards one worker, in a lab whose link drops frames; a capture ran for one of the five and shows the segment lost; brought about by dropping the segment, on the release as shipped too (Measurements, after the first-answer table). The machine keeps running where it was. That the first four lost that segment is not shown: no capture ran then. One more move was called off while held for a reason not found: a part of its last came a second late, with no packet seen lost.
- **Not restored**: the settings `direct` makes on the card (`proxy_ndp`, `forwarding`, `accept_ra`) stay when the mode is turned off.
- **Not verified**: arm64; guest kernels before 6.8 for the fork's last second (by reading the source only); `virtax-install` writing the keys to a real cluster (its tests cover the keys and the host settings; the labs were run by replacing the worker and the guest library on `v0.1.27` clusters).
- **A lab artifact, not the datapath's**: QEMU's user-mode network ignores the maximum segment size a machine offers over IPv6, so a large download from the real internet stalls in these labs. Through a real Linux router 20 MB arrive in 1 s with the right checksum.

## Where the change is

Every commit after the tag `v0.1.27` on the branch `ipv6-machines` is this change, and nothing else is on it. By part, lines added and removed:

| Part | Where | + | - |
|---|---|---|---|
| The packet programs | `worker/ebpf/src/` (`machine6.rs`, `outside6.rs`, `egress6.rs`, `from_this_host6.rs`, `from_other_hosts6.rs`, `ndp.rs`) | 829 | 3 |
| What programs and worker share: the address plan, layouts, the frames the worker builds | `worker/network/maps/src/v6.rs`, `lib.rs` | 610 | 3 |
| The worker: host settings, the table, neighbours, advertisements, the never-list | `worker/network/src/`, `worker/bin/src/` | 3,200 | 48 |
| The guest's init | `guest/init/src/nets/` | 282 | 0 |
| The installer and the release's list of keys | `installer/`, `release/manifest` | 398 | 4 |
| Tests | `worker/network/tests/v6.rs`, `worker/network/src/tests/ipv6.rs`, `*_tests.rs` | 6,162 | 8 |
| Proof scripts for a running cluster | `worker/try/ipv6-*` | 2,150 | 1 |

The six IPv4 programs are instruction for instruction what `v0.1.27` builds (`tests/loads.kept` holds their counts per kernel, unchanged). The control plane, the ingress nodes, the API, the SDKs and `vx` are not touched.

## License

Nothing about the licenses changes: each new file is under the license of the directory it is in, as `REUSE.toml` and `LICENSE` say. The changes are the entrant's own work (team MDlog), made during the hackathon.
