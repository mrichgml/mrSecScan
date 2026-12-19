import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilderFactory;

class T {
    void bad() throws Exception {
        // ruleid: mrsecscan.java.xxe-document-builder
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.newDocumentBuilder();
    }

    void good() throws Exception {
        // ok: mrsecscan.java.xxe-document-builder
        DocumentBuilderFactory f = DocumentBuilderFactory.newInstance();
        f.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        f.newDocumentBuilder();
    }
}
