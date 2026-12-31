# The runs behind IPV6.md

What the three scripts beside this directory (`ipv6-paths`, `ipv6-move-off`, `ipv6-first`) wrote on 30 December 2026 against a lab of three QEMU/KVM nodes (two workers, and an ingress node that is also the router of the workers' link, with an outside host behind it), on the build of commit 2514ac2ed unless a file's name says otherwise. Nothing was run again for a better number. Times are UTC. The last column of a row names where the run's notes lay on the lab's host.

| File | What it is |
|---|---|
| `move-off.power-cut.tsv` | 30 trials: one machine, an IPv4 and an IPv6 stream to the outside at once, moved live, the worker it left powered off 2 s later, watched 60 s |
| `move-off.control.tsv` | 5 trials of the same without the power-off |
| `move-off.table.txt` | `ipv6-move-off --table` of the two files above |
| `first.rows.tsv`, `first.table.txt` | `ipv6-first`, 20 turns of create, fork, move and wake, and its table. The run ended FAIL: the cluster called off 2 of its 20 moves |
| `first.called-off.worker-0.journal.txt` | the two lines the source worker logged for those moves |
| `called-off-control.release.tsv`, `called-off-control.this-build.tsv` | the control for those called-off moves: the same turn up to its move, 20 turns on the release as shipped (0 of 40 moves called off) and 22 on this build (2 of 42, both to worker-1), one row for each move |
| `called-off-control.this-build.called-off.txt` | what both workers logged around the two moves called off in the control |
| `called-off-logged.tsv`, `called-off-logged.patch` | the control's turn again, 60 turns on this build's code with log lines added on the disks' hand-over (the patch): 0 of 120 moves called off |
| `called-off-dropped-syn.rule.nft` | the rule that dropped SYNs from worker-0's node to the workers' port (7403) at worker-1's node, here one in 5; run 2 let a connection lose its SYN once at most, run 3 dropped one in 2 |
| `called-off-dropped-syn.this-build.1.txt`, `.2.txt`, `.3.txt` | three runs under that rule on this build's code with the log lines: for each move every SYN the leaving worker sent, against the moment the machine was held and the asking for the disks, whether it was answered or sent again, and how the move ended. n1 is worker-0's node (and the control node's), n2 worker-1's; "diag" lines are the patch's |
| `called-off-dropped-syn.release.txt` | the same under the rule above on the release `v0.1.27` as shipped |
| `called-off-caught.logged.1.txt`, `.2.txt`, `called-off-caught.logged.tsv` | the control's turn again on this build's code with the log lines, 150 turns in two legs, with every SYN, FIN and RST of the workers' port captured at both nodes and the desktop's count of the link's dropped frames: for each move the same account as under the rule above, with nothing dropped on purpose. One move to worker-1 of 147 was called off with the disks' line (`natural-b-2` turn 11 in the second file): its hand-over SYN never came to worker-1's node. 13 more of the 290 moves were given up before the machine was held ("its rounds cannot close"), the desktop under load |
| `called-off-caught.this-build.txt`, `called-off-caught.this-build.tsv` | the same on this build as it is, 100 turns: none called off with the disks' line; one move to worker-1 called off while held with "did not take the last of the machine" (`natural-f-1` turn 25), no SYN of it lost; 2 of the 199 moves given up before the machine was held |
| `called-off-directions.txt` | the two directions of the 60-turn logged run side by side, from whole captures at both nodes: what each node sends around its hand-over SYN, and which frames were lost there |
| `paths.direct.out`, `paths.nat.out` | `ipv6-paths` in each mode |
| `paths.direct.before-the-review-fixes.out` | the same script one commit range earlier (4fac5fbd7): the four claims that fail there are what the review found |
| `advertisement-after-move.tsv` | a machine's counters of router advertisements and neighbour solicitations before and after each of two moves |
| `throughput.tsv` | one iperf3 TCP stream for 10 s between machines on the two workers, by family and direction |
