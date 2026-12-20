fn bad() {
    let user = std::env::var("USER").unwrap();
    // ruleid: mrsecscan.rust.log-injection
    log::info!("user {}", user);
    // ruleid: mrsecscan.rust.log-injection
    tracing::warn!("header {}", user);
}

fn good() {
    let user = std::env::var("USER").unwrap();
    let clean = user.replace('\n', "").replace('\r', "");
    // ok: mrsecscan.rust.log-injection
    log::info!("user {}", clean);
    // ok: mrsecscan.rust.log-injection
    log::info!("started");
}
