use std::process::Command;

fn run(user: &str) {
    // ruleid: mrsecscan.rust.command-shell
    let _ = Command::new("sh").arg("-c").arg(format!("ping {}", user)).status();
    // ok: mrsecscan.rust.command-shell
    let _ = Command::new("sh").arg("-c").arg("ls").status();
    // ok: mrsecscan.rust.command-shell
    let _ = Command::new("ping").arg(user).status();
}
