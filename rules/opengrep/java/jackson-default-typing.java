import com.fasterxml.jackson.databind.ObjectMapper;

class T {
    void bad(ObjectMapper mapper) {
        // ruleid: mrsecscan.java.jackson-default-typing
        mapper.enableDefaultTyping();
        // ruleid: mrsecscan.java.jackson-default-typing
        mapper.activateDefaultTyping(null);
    }

    Object good(ObjectMapper mapper, String json) throws Exception {
        // ok: mrsecscan.java.jackson-default-typing
        return mapper.readValue(json, User.class);
    }

    static class User { }
}
