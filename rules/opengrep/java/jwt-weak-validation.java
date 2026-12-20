class T {
    void bad(String token) {
        // ruleid: mrsecscan.java.jwt-weak-validation
        JWT.decode(token);
        // ruleid: mrsecscan.java.jwt-weak-validation
        parser.parseClaimsJwt(token);
        // ruleid: mrsecscan.java.jwt-weak-validation
        parser.parseUnsecuredClaims(token);
        // ruleid: mrsecscan.java.jwt-weak-validation
        Jwts.parser().unsecured();
        // ruleid: mrsecscan.java.jwt-weak-validation
        Algorithm.none();
    }

    void good(String token, Object key) {
        // ok: mrsecscan.java.jwt-weak-validation
        JWT.require(Algorithm.HMAC256(key)).build().verify(token);
        // ok: mrsecscan.java.jwt-weak-validation
        parser.parseClaimsJws(token);
        // ok: mrsecscan.java.jwt-weak-validation
        Jwts.parser().verifyWith(key).build().parseSignedClaims(token);
    }
}
