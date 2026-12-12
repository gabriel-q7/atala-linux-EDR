//! Host files parsed by the inventory: /etc/passwd and /etc/group, dpkg and
//! pacman databases, /proc/net tables and /proc/<pid>/stat and status.
#![no_main]

use atala_core::inventory::{accounts, network, packages, processes};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|text: &str| {
    let _ = accounts::parse_passwd(text);
    let _ = accounts::parse_group(text);
    let _ = packages::parse_dpkg_status(text);
    let _ = packages::parse_pacman_desc(text);
    let _ = network::parse_table(text, "tcp");
    let _ = network::parse_table(text, "tcp6");
    let _ = processes::parse_stat(text);
    let _ = processes::parse_status_uid(text);
});
