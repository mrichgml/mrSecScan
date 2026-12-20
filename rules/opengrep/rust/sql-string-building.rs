fn query(name: &str) -> String {
    // ruleid: mrsecscan.rust.sql-string-building
    format!("SELECT * FROM users WHERE name = '{}'", name)
}

fn greet(name: &str) -> String {
    // ok: mrsecscan.rust.sql-string-building
    format!("hello {}", name)
}
