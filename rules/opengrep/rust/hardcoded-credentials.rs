fn connect() {
    // ruleid: mrsecscan.rust.hardcoded-credentials
    const DB_PASSWORD: &str = "hunter2-prod";
    // ok: mrsecscan.rust.hardcoded-credentials
    const PASSWORD_PROPERTY: &str = "";
    // ruleid: mrsecscan.rust.hardcoded-credentials
    let api_key = "abcd1234";
    // ok: mrsecscan.rust.hardcoded-credentials
    let api_key = std::env::var("API_KEY").unwrap_or_default();
    let _ = (DB_PASSWORD, PASSWORD_PROPERTY, api_key);
}
