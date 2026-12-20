enum Algorithm {
    HS256,
    None,
}

struct Validation;

impl Validation {
    fn default() -> Self {
        Validation
    }
    fn insecure_disable_signature_validation(&mut self) {}
}

mod dangerous {
    pub fn insecure_decode<T>(_token: &str) -> T {
        todo!()
    }
}

fn decode<T>(_token: &str, _key: &[u8], _validation: &Validation) -> T {
    todo!()
}

fn bad(token: &str) {
    // ruleid: mrsecscan.rust.jwt-weak-validation
    let _claims: String = dangerous::insecure_decode(token);
    let mut validation = Validation::default();
    // ruleid: mrsecscan.rust.jwt-weak-validation
    validation.insecure_disable_signature_validation();
    // ruleid: mrsecscan.rust.jwt-weak-validation
    let _alg = Algorithm::None;
}

fn good(token: &str, key: &[u8]) {
    let validation = Validation::default();
    // ok: mrsecscan.rust.jwt-weak-validation
    let _claims: String = decode(token, key, &validation);
    // ok: mrsecscan.rust.jwt-weak-validation
    let _alg = Algorithm::HS256;
}
