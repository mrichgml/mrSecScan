#include <libxml/parser.h>

void bad(const char* xml, int len)
{
    // ruleid: mrsecscan.cpp.xxe-libxml2
    xmlDocPtr a = xmlReadMemory(xml, len, "mem.xml", NULL, XML_PARSE_NOENT);
    // ruleid: mrsecscan.cpp.xxe-libxml2
    xmlDocPtr b = xmlParseFile("input.xml");
    // ruleid: mrsecscan.cpp.xxe-libxml2
    xmlDocPtr c = xmlReadFile("input.xml", NULL, 0);
}

void good(const char* xml, int len)
{
    // ok: mrsecscan.cpp.xxe-libxml2
    xmlDocPtr d = xmlReadMemory(xml, len, "mem.xml", NULL, XML_PARSE_NONET);
    // ok: mrsecscan.cpp.xxe-libxml2
    xmlDocPtr e = xmlReadFile("input.xml", NULL, XML_PARSE_NONET);
}
