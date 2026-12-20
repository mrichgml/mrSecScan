import java.io.InputStream;
import java.io.ObjectInputStream;
import java.beans.XMLDecoder;

class T {
    Object bad(InputStream in) throws Exception {
        ObjectInputStream ois = new ObjectInputStream(in);
        // ruleid: mrsecscan.java.insecure-deserialization
        Object a = ois.readObject();
        // ruleid: mrsecscan.java.insecure-deserialization
        Object b = new XMLDecoder(in).readObject();
        // ruleid: mrsecscan.java.insecure-deserialization
        Object c = new ObjectInputStream(in).readObject();
        return a != null ? a : (b != null ? b : c);
    }

    Object badTry(InputStream in) throws Exception {
        try (ObjectInputStream ois = new ObjectInputStream(in)) {
            // ruleid: mrsecscan.java.insecure-deserialization
            return ois.readObject();
        }
    }

    Object good(InputStream in) throws Exception {
        // ok: mrsecscan.java.insecure-deserialization
        return in.read();
    }

    Object alsoGood(java.io.Reader reader) throws Exception {
        // ok: mrsecscan.java.insecure-deserialization
        return reader.read();
    }
}
