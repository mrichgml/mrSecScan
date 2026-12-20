//! Intentionally vulnerable fixture. Do not copy this code.

#![allow(dead_code)]

use std::mem;
use std::process::Command;
use std::rc::Rc;

const DB_PASSWORD: &str = "hunter2-prod";

pub fn leak() {
    mem::forget(Rc::new(55));
}

pub fn first(value: Option<i32>) -> i32 {
    value.unwrap()
}

pub fn at(bytes: &[u8], index: usize) -> u8 {
    bytes[index]
}

pub fn ping(host: &str) {
    let _ = Command::new("sh")
        .arg("-c")
        .arg(format!("ping -c 1 {}", host))
        .status();
}

pub fn lookup(name: &str) -> String {
    format!("SELECT * FROM users WHERE name = '{}'", name)
}

struct ClientBuilder;

impl ClientBuilder {
    fn danger_accept_invalid_certs(self, _accept: bool) -> Self {
        self
    }
}

pub fn insecure_client() {
    let builder = ClientBuilder;
    let _ = builder.danger_accept_invalid_certs(true);
}

pub fn password() -> &'static str {
    DB_PASSWORD
}

pub fn now() {
    let _ = time::now();
}
