struct ClientBuilder;

impl ClientBuilder {
    fn danger_accept_invalid_certs(self, _accept: bool) -> Self {
        self
    }
    fn danger_accept_invalid_hostnames(self, _accept: bool) -> Self {
        self
    }
}

fn client() {
    let builder = ClientBuilder;
    // ruleid: mrsecscan.rust.tls-verification-disabled
    let _ = builder.danger_accept_invalid_certs(true);
}

fn safe_client() {
    let builder = ClientBuilder;
    // ok: mrsecscan.rust.tls-verification-disabled
    let _ = builder.danger_accept_invalid_certs(false);
}
