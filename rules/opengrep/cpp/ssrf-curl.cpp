#include <curl/curl.h>

void bad(CURL* curl, const char* userUrl)
{
    // ruleid: mrsecscan.cpp.ssrf-curl
    curl_easy_setopt(curl, CURLOPT_URL, userUrl);
}

void good(CURL* curl)
{
    // ok: mrsecscan.cpp.ssrf-curl
    curl_easy_setopt(curl, CURLOPT_URL, "https://example.com/health");
}
