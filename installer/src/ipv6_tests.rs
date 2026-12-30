//! Machines' IPv6 in the cluster file: a worker's `ipv6_prefix`, `ipv6_outside`, `ipv6_card` and `ipv6_never`,
//! said once under `[cluster.worker]` or by the worker itself, reach the worker's arguments, and only under a
//! prefix: a cluster file without the keys is rendered as it always was.

use tempfile::TempDir;

use crate::render::{RenderedCluster, render_all};
use crate::spec::ClusterSpec;
use crate::state::ClusterState;
use crate::up::{IPV6_PREFIX, ReleaseManifest, strict_keys, unknown_to};

const EXAMPLE: &str = include_str!("../cluster.example.toml");
const SINGLE_NODE: &str = include_str!("../single-node.example.toml");

/// What `[cluster.worker]` of the starter shows of IPv6, commented.
const SHOWN: &str = "# ipv6_prefix = \"fd5a:172b:1::/64\"\n# ipv6_outside = \"nat\"\n";

/// The starter with `said` where it shows the prefix and how IPv6 leaves.
fn starter_saying(said: &str) -> String {
    assert!(EXAMPLE.contains(SHOWN), "the starter shows the keys");
    EXAMPLE.replacen(SHOWN, said, 1)
}

/// A cluster of two workers on one shared pool, `shared` said under `[cluster.worker]` and each worker saying
/// its `own`.
fn two_workers(shared: &str, own: [&str; 2]) -> String {
    format!(
        r#"
[cluster.worker]
{shared}

[cluster.worker.storage.target]
paths = ["10.0.0.10:4420"]
subsystem = "nqn.2024-08.example:block"

[cluster.worker.storage.pools.storage-1]
nguid = "00000000-0000-4000-8000-0000000000aa"

[[control]]
name = "ctl-0"
ssh = "ubuntu@10.0.0.1"
at = "10.0.0.1"

[[worker]]
name = "worker-0"
ssh = "ubuntu@10.0.0.2"
at = "10.0.0.2"
{}

[worker.storage.target]
host_nqn = "nqn.2014-08.example:worker-0"
host_id = "00000000-0000-4000-8000-000000000001"

[[worker]]
name = "worker-1"
ssh = "ubuntu@10.0.0.3"
at = "10.0.0.3"
{}

[worker.storage.target]
host_nqn = "nqn.2014-08.example:worker-1"
host_id = "00000000-0000-4000-8000-000000000002"
"#,
        own[0], own[1]
    )
}

/// Every configuration the installer would write for `text`, with the keys of `state`.
fn rendered(text: &str, state: &ClusterState) -> Vec<String> {
    let spec = ClusterSpec::parse(text).expect("the cluster file is valid");
    let RenderedCluster {
        controls,
        workers,
        ingress,
    } = render_all(&spec, state).expect("rendered");
    controls
        .into_iter()
        .flat_map(|control| [control.control_toml, control.console_env])
        .chain(
            workers
                .into_iter()
                .flat_map(|worker| [worker.worker_toml, worker.storage_toml, worker.worker_env]),
        )
        .chain(
            ingress
                .into_iter()
                .flat_map(|ingress| [ingress.ingress_toml, ingress.ingress_env]),
        )
        .collect()
}

/// The arguments each worker of `text` is given.
fn arguments(text: &str) -> Vec<String> {
    let spec = ClusterSpec::parse(text).expect("the cluster file is valid");
    let temp = TempDir::new().expect("a directory");
    let state = ClusterState::load_or_init(temp.path(), true).expect("a state");
    render_all(&spec, &state)
        .expect("rendered")
        .workers
        .into_iter()
        .map(|worker| worker.worker_env)
        .collect()
}

fn refusal(text: &str) -> String {
    format!(
        "{:#}",
        ClusterSpec::parse(text).expect_err("the installer refuses the file")
    )
}

/// The starter says nothing of IPv6: each file written for it is, byte for byte, what was written before there
/// were the keys, and none names IPv6. With a prefix said, only the worker's arguments change, and only at their
/// end.
#[test]
fn a_cluster_file_without_the_keys_renders_what_it_always_did_and_a_prefix_adds_only_arguments() {
    let temp = TempDir::new().expect("a directory");
    let state = ClusterState::load_or_init(temp.path(), true).expect("a state");
    let without = rendered(EXAMPLE, &state);
    assert_eq!(
        without.len(),
        7,
        "two files of control's, three of the worker's, two of ingress's"
    );
    assert_eq!(without[4], "VIRTAX_WORKER_ARGS=\"--outside eth0\"\n");
    assert!(
        without
            .iter()
            .all(|file| !file.to_lowercase().contains("ipv6")),
        "no file names IPv6"
    );
    assert!(
        strict_keys(&ClusterSpec::parse(EXAMPLE).expect("the starter"))
            .iter()
            .all(|key| key.knows != IPV6_PREFIX),
        "and nothing is asked of a release"
    );

    let with = rendered(
        &starter_saying("ipv6_prefix = \"fd5a:172b:1::/64\"\n"),
        &state,
    );
    assert_eq!(
        with[4],
        "VIRTAX_WORKER_ARGS=\"--outside eth0 --ipv6-prefix fd5a:172b:1::/64\"\n"
    );
    for (at, (with, without)) in with.iter().zip(&without).enumerate() {
        assert!(at == 4 || with == without, "file {at} is as it was");
    }
}

#[test]
fn how_ipv6_leaves_and_its_card_are_given_only_when_said_and_after_every_other_argument() {
    let said = starter_saying("ipv6_prefix = \"fd5a:172b:1::/64\"\nipv6_outside = \"direct\"\n")
        .replacen("# ipv6_card = \"eth1\"", "ipv6_card = \"eth1\"", 1)
        .replacen(
            "# scratch = \"/var/lib/virtax/worker/scratch\"",
            "scratch = \"/mnt/scratch\"",
            1,
        );
    assert_eq!(
        arguments(&said),
        [
            "VIRTAX_WORKER_ARGS=\"--outside eth0 --scratch /mnt/scratch --ipv6-prefix fd5a:172b:1::/64 --ipv6-outside direct --ipv6-card eth1\"\n"
        ]
    );
    assert_eq!(
        arguments(&starter_saying(
            "ipv6_prefix = \"FD5A:172B:1:0::/64\"\nipv6_outside = \"nat\"\n"
        )),
        [
            "VIRTAX_WORKER_ARGS=\"--outside eth0 --ipv6-prefix fd5a:172b:1::/64 --ipv6-outside nat\"\n"
        ],
        "the prefix as an address is written, however the file writes it"
    );
}

#[test]
fn the_keys_said_once_reach_every_worker_and_a_worker_s_own_card_wins() {
    let shared = "outside = \"eth0\"\nipv6_prefix = \"2001:db8:5:9::/64\"\nipv6_outside = \"direct\"\nipv6_card = \"eth1\"";
    assert_eq!(
        arguments(&two_workers(shared, ["", "ipv6_card = \"bond0.12\""])),
        [
            "VIRTAX_WORKER_ARGS=\"--outside eth0 --ipv6-prefix 2001:db8:5:9::/64 --ipv6-outside direct --ipv6-card eth1\"\n",
            "VIRTAX_WORKER_ARGS=\"--outside eth0 --ipv6-prefix 2001:db8:5:9::/64 --ipv6-outside direct --ipv6-card bond0.12\"\n",
        ]
    );
    assert_eq!(
        arguments(&two_workers(
            "",
            [
                "ipv6_prefix = \"fd00:1:2:3::/64\"\nipv6_card = \"eth1\"",
                "ipv6_prefix = \"fd00:1:2:3::/64\"\noutside = \"eth0\"",
            ]
        )),
        [
            "VIRTAX_WORKER_ARGS=\"--ipv6-prefix fd00:1:2:3::/64 --ipv6-card eth1\"\n",
            "VIRTAX_WORKER_ARGS=\"--outside eth0 --ipv6-prefix fd00:1:2:3::/64\"\n",
        ],
        "each worker's own, and a card for IPv6 alone is card enough"
    );
}

#[test]
fn a_prefix_that_is_not_the_first_64_bits_of_an_address_is_refused_in_words() {
    for (said, why) in [
        ("fd5a:172b:1::/48", "which is not a /64"),
        ("fd5a:172b:1::", "which is not a /64"),
        ("fd5a:172b:1::/64/64", "which is not a /64"),
        ("10.64.0.0/64", "whose address is not an IPv6 address"),
        ("fd5a:172b:1::g/64", "whose address is not an IPv6 address"),
        ("fd5a:172b:1::1/64", "which has bits set after its first 64"),
        (
            "fd5a:172b:1:0:8000::/64",
            "which has bits set after its first 64",
        ),
        (
            "fe80::/64",
            "under which no machine has an address of its own",
        ),
        (
            "ff02::/64",
            "under which no machine has an address of its own",
        ),
        ("::/64", "under which no machine has an address of its own"),
    ] {
        let refused = refusal(&starter_saying(&format!("ipv6_prefix = {said:?}\n")));
        assert!(
            refused.contains(&format!("a worker's ipv6_prefix is {said:?}, {why}"))
                && refused.contains("such as \"fd5a:172b:1::/64\""),
            "{said}: {refused}"
        );
    }
}

#[test]
fn how_ipv6_leaves_is_nat_or_direct_and_nothing_else() {
    for said in ["routed", "NAT", ""] {
        let refused = refusal(&starter_saying(&format!(
            "ipv6_prefix = \"fd5a:172b:1::/64\"\nipv6_outside = {said:?}\n"
        )));
        assert!(
            refused.contains(&format!(
                "a worker's ipv6_outside is {said:?}: it is \"nat\""
            )) && refused.contains("or \"direct\""),
            "{said}: {refused}"
        );
    }
}

#[test]
fn a_prefix_needs_a_card_and_a_key_that_says_nothing_without_a_prefix_is_refused() {
    let no_card = starter_saying("ipv6_prefix = \"fd5a:172b:1::/64\"\n").replacen(
        "\noutside = \"eth0\"\n",
        "\n",
        1,
    );
    assert_eq!(
        refusal(&no_card),
        "worker 'worker-0' sets ipv6_prefix = \"fd5a:172b:1::/64\" and names no card: what its machines send to the outside over IPv6 leaves by ipv6_card, or by outside when ipv6_card is left out; give the worker one of them"
    );
    for (key, said) in [
        ("ipv6_outside", "ipv6_outside = \"direct\"\n"),
        ("ipv6_card", "ipv6_card = \"eth1\"\n"),
        ("ipv6_never", "ipv6_never = [\"2001:db8:aa::/48\"]\n"),
    ] {
        assert_eq!(
            refusal(&starter_saying(said)),
            format!(
                "worker 'worker-0' sets {key} and no ipv6_prefix: its machines have IPv6 only under a prefix, so {key} would say nothing; set ipv6_prefix, or leave {key} out"
            )
        );
    }
    let refused = refusal(&starter_saying(
        "ipv6_prefix = \"fd5a:172b:1::/64\"\nipv6_card = \"eth 1\"\n",
    ));
    assert!(
        refused.contains("worker 'worker-0''s ipv6_card \"eth 1\" holds a space")
            && refused.contains("which its unit's arguments cannot carry"),
        "{refused}"
    );
}

#[test]
fn every_worker_has_the_same_prefix_or_none_has() {
    let own = |prefix: &str| format!("outside = \"eth0\"\nipv6_prefix = {prefix:?}");
    assert_eq!(
        refusal(&two_workers(
            "",
            [&own("fd5a:172b:1::/64"), &own("fd5a:172b:2::/64")]
        )),
        "worker 'worker-0' sets ipv6_prefix = \"fd5a:172b:1::/64\" and worker 'worker-1' sets ipv6_prefix = \"fd5a:172b:2::/64\": every worker of a cluster has the same ipv6_prefix, since a machine's IPv6 address is made of it and stays the machine's on whichever worker it runs; say it once for every worker under [cluster.worker]"
    );
    for workers in [
        [own("fd5a:172b:1::/64"), String::from("outside = \"eth0\"")],
        [String::from("outside = \"eth0\""), own("fd5a:172b:1::/64")],
    ] {
        let refused = refusal(&two_workers("", [&workers[0], &workers[1]]));
        assert!(
            refused.contains("sets no ipv6_prefix: every worker of a cluster has the same")
                && refused.contains("sets ipv6_prefix = \"fd5a:172b:1::/64\" and worker '"),
            "{refused}"
        );
    }
    ClusterSpec::parse(&two_workers(
        "",
        [&own("fd5a:172b:1::/64"), &own("fd5a:172b:1:0::/64")],
    ))
    .expect("one prefix, written two ways");
    ClusterSpec::parse(&two_workers("outside = \"eth0\"", ["", ""])).expect("no worker has one");
}

/// What the starter shows of the blocks no machine reaches, commented.
const NEVER_SHOWN: &str = "# ipv6_never = [\"2001:db8:aa::/48\", \"fd12:3456:789a::/48\"]\n";

#[test]
fn each_block_no_machine_reaches_is_one_argument_after_the_others_for_ipv6() {
    let said = starter_saying("ipv6_prefix = \"fd5a:172b:1::/64\"\n")
        .replacen("# ipv6_card = \"eth1\"", "ipv6_card = \"eth1\"", 1)
        .replacen(
            NEVER_SHOWN,
            "ipv6_never = [\"2001:DB8:AA:0::/48\", \"fd12:3456:789a::/48\", \"::/0\", \"2001:db8::1/128\"]\n",
            1,
        );
    assert_eq!(
        arguments(&said),
        [
            "VIRTAX_WORKER_ARGS=\"--outside eth0 --ipv6-prefix fd5a:172b:1::/64 --ipv6-card eth1 --ipv6-never 2001:db8:aa::/48 --ipv6-never fd12:3456:789a::/48 --ipv6-never ::/0 --ipv6-never 2001:db8::1/128\"\n"
        ],
        "each block as an address and a length are written, however the file writes them"
    );
    assert_eq!(
        arguments(&starter_saying(
            "ipv6_prefix = \"fd5a:172b:1::/64\"\nipv6_never = []\n"
        )),
        ["VIRTAX_WORKER_ARGS=\"--outside eth0 --ipv6-prefix fd5a:172b:1::/64\"\n"],
        "no block named is no argument"
    );
}

#[test]
fn the_blocks_said_once_reach_every_worker_and_every_worker_has_the_same() {
    let shared = "outside = \"eth0\"\nipv6_prefix = \"fd5a:172b:1::/64\"\nipv6_never = [\"2001:db8:aa::/48\", \"2001:db8:bb::/48\"]";
    assert_eq!(
        arguments(&two_workers(shared, ["", ""])),
        ["VIRTAX_WORKER_ARGS=\"--outside eth0 --ipv6-prefix fd5a:172b:1::/64 --ipv6-never 2001:db8:aa::/48 --ipv6-never 2001:db8:bb::/48\"\n";
            2]
    );
    // A machine moves between workers: it is kept from the same blocks on each.
    let own =
        |never: &str| format!("outside = \"eth0\"\nipv6_prefix = \"fd5a:172b:1::/64\"\n{never}");
    assert_eq!(
        refusal(&two_workers(
            "",
            [
                &own("ipv6_never = [\"2001:db8:bb::/48\", \"2001:db8:aa::/48\"]"),
                &own("ipv6_never = [\"2001:db8:aa::/48\"]"),
            ]
        )),
        "worker 'worker-0' sets ipv6_never = [\"2001:db8:aa::/48\", \"2001:db8:bb::/48\"] and worker 'worker-1' sets ipv6_never = [\"2001:db8:aa::/48\"]: every worker of a cluster keeps its machines from the same blocks, since a machine moves between workers and would reach on one what another refuses it; say it once for every worker under [cluster.worker]"
    );
    let refused = refusal(&two_workers(
        "",
        [&own("ipv6_never = [\"2001:db8:aa::/48\"]"), &own("")],
    ));
    assert!(
        refused.contains("and worker 'worker-1' sets ipv6_never = []: every worker of a cluster"),
        "{refused}"
    );
    // The same blocks in another order, or one of them written twice, are the same blocks.
    ClusterSpec::parse(&two_workers(
        "",
        [
            &own("ipv6_never = [\"2001:db8:bb::/48\", \"2001:db8:aa::/48\"]"),
            &own(
                "ipv6_never = [\"2001:db8:aa::/48\", \"2001:db8:bb:0::/48\", \"2001:db8:aa::/48\"]",
            ),
        ],
    ))
    .expect("the same blocks, written two ways");
}

#[test]
fn a_block_that_is_not_an_address_and_a_length_with_nothing_set_after_it_is_refused_in_words() {
    for (said, why) in [
        ("2001:db8:aa::", "which has no length"),
        ("10.64.0.0/10", "whose address is not an IPv6 address"),
        ("2001:db8:aa::g/48", "whose address is not an IPv6 address"),
        (
            "2001:db8:aa::/129",
            "whose length is not a number up to 128",
        ),
        (
            "2001:db8:aa::/48/48",
            "whose length is not a number up to 128",
        ),
        ("2001:db8:aa::/", "whose length is not a number up to 128"),
        (
            "fd00:ec2::254/32",
            "which has bits set after its first 32 (it is an address in fd00:ec2::/32)",
        ),
        (
            "2001:db8:ab::/47",
            "which has bits set after its first 47 (it is an address in 2001:db8:aa::/47)",
        ),
        (
            "8000::/0",
            "which has bits set after its first 0 (it is an address in ::/0)",
        ),
    ] {
        let refused = refusal(&starter_saying(&format!(
            "ipv6_prefix = \"fd5a:172b:1::/64\"\nipv6_never = [\"2001:db8:bb::/48\", {said:?}]\n"
        )));
        assert!(
            refused.contains(&format!("a worker's ipv6_never names {said:?}, {why}"))
                && refused.contains("such as \"2001:db8:aa::/48\""),
            "{said}: {refused}"
        );
    }
}

#[test]
fn more_blocks_than_a_worker_keeps_are_refused_and_as_many_are_given() {
    let naming = |blocks: usize| {
        let blocks: Vec<String> = (0..blocks)
            .map(|block| format!("\"2001:db8:{block:x}::/48\""))
            .collect();
        starter_saying(&format!(
            "ipv6_prefix = \"fd5a:172b:1::/64\"\nipv6_never = [{}]\n",
            blocks.join(", ")
        ))
    };
    assert_eq!(
        refusal(&naming(256)),
        "worker 'worker-0' names 256 blocks in ipv6_never, and a worker keeps at most 255: one given more does not start; name fewer, wider blocks"
    );
    let given = arguments(&naming(255));
    assert_eq!(given[0].matches("--ipv6-never ").count(), 255);
}

/// A worker of a release before does not start with an argument it does not know, so the key is one of those a
/// release must say it knows: the release build says so, and a cluster file without the key asks nothing.
#[test]
fn a_release_that_does_not_say_it_knows_ipv6_prefix_is_refused_while_a_worker_sets_it() {
    let spec = ClusterSpec::parse(&starter_saying("ipv6_prefix = \"fd5a:172b:1::/64\"\n"))
        .expect("the cluster file may say a prefix");
    let keys = strict_keys(&spec);
    assert_eq!(
        keys.iter().map(|key| key.knows).collect::<Vec<_>>(),
        [IPV6_PREFIX]
    );
    let older: ReleaseManifest = serde_json::from_str(
        r#"{"version":"0.1.27","kernel_releases":["k"],"guest_library":"g","knows":["own.api_listen"]}"#,
    )
    .expect("a manifest of a release before");
    assert!(!older.knows(IPV6_PREFIX));
    assert_eq!(
        unknown_to(&keys[0], "0.1.27"),
        "a worker sets ipv6_prefix, and release 0.1.27 does not say it knows the key: a node reads its configuration strictly and does not start with a key it does not know; install a release that knows it, or leave ipv6_prefix out"
    );
    assert!(
        include_str!("../../release/manifest").contains(&format!("\"{IPV6_PREFIX}\"")),
        "the release build writes the key into its manifest"
    );
    // The blocks no machine reaches are said only under a prefix, and came with it: a release that knows the
    // prefix knows them, and nothing more is asked of one.
    let spec = ClusterSpec::parse(&starter_saying(
        "ipv6_prefix = \"fd5a:172b:1::/64\"\nipv6_never = [\"2001:db8:aa::/48\"]\n",
    ))
    .expect("the cluster file may name blocks");
    assert_eq!(
        strict_keys(&spec)
            .iter()
            .map(|key| key.knows)
            .collect::<Vec<_>>(),
        [IPV6_PREFIX]
    );
}

#[test]
fn both_starters_show_the_keys_and_read_with_them_said() {
    let full = starter_saying("ipv6_prefix = \"fd5a:172b:1::/64\"\nipv6_outside = \"nat\"\n")
        .replacen("# ipv6_card = \"eth1\"", "ipv6_card = \"eth1\"", 1)
        .replacen("# ipv6_card = \"eth2\"", "ipv6_card = \"eth2\"", 1);
    assert_eq!(
        arguments(&full),
        [
            "VIRTAX_WORKER_ARGS=\"--outside eth0 --ipv6-prefix fd5a:172b:1::/64 --ipv6-outside nat --ipv6-card eth2\"\n"
        ],
        "the worker's own card wins"
    );
    assert!(
        EXAMPLE.contains(NEVER_SHOWN),
        "the starter shows the blocks"
    );
    assert_eq!(
        arguments(&full.replacen(NEVER_SHOWN, &NEVER_SHOWN[2..], 1)),
        [
            "VIRTAX_WORKER_ARGS=\"--outside eth0 --ipv6-prefix fd5a:172b:1::/64 --ipv6-outside nat --ipv6-card eth2 --ipv6-never 2001:db8:aa::/48 --ipv6-never fd12:3456:789a::/48\"\n"
        ]
    );
    let shown = "# ipv6_prefix = \"fd5a:172b:1::/64\"\n";
    assert!(SINGLE_NODE.contains(shown), "the single node's starter");
    let single = SINGLE_NODE.replacen(shown, "ipv6_prefix = \"fd5a:172b:1::/64\"\n", 1);
    let spec = ClusterSpec::parse(&single).expect("the single node's starter with a prefix");
    assert_eq!(
        spec.worker[0].ipv6_prefix.map(|prefix| prefix.to_string()),
        Some("fd5a:172b:1::/64".to_owned())
    );
    let shown = "# ipv6_never = [\"2001:db8:aa::/48\"]\n";
    assert!(SINGLE_NODE.contains(shown), "the single node's starter");
    let spec = ClusterSpec::parse(&single.replacen(shown, &shown[2..], 1))
        .expect("the single node's starter with a block");
    assert_eq!(
        spec.worker[0]
            .ipv6_never
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>(),
        ["2001:db8:aa::/48"]
    );
}
