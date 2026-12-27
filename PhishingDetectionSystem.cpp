#include "gui_window.h"
#include <cctype>
#include <sstream>
#include <string>

using namespace std;

// Risk point aur reason store karne ke liye struct
struct Finding {
    int points;
    string reason;
};

// Parsed URL parts
struct UrlInfo {
    bool valid;
    string scheme;     // "http" or "https"
    string userinfo;   // text before '@'
    string host;       // domain or IP
    string port;
    string rest;       // path + query
};

// Stage 2 ke liye simple network/redirect info struct
struct NetworkInfo {
    bool dnsResolved;
    bool sslValid;
    int redirectCount;
    string finalUrl;
    string serverIp;
    string htmlBody;
};

// -------------------- Small Helper Functions --------------------

string toLowerStr(string s) {
    for (int i = 0; i < (int)s.length(); i++) {
        s[i] = (char)tolower((unsigned char)s[i]);
    }
    return s;
}

string trimStr(const string& s) {
    int start = 0;
    int end = (int)s.length() - 1;
    while (start <= end && isspace((unsigned char)s[start])) start++;
    while (end >= start && isspace((unsigned char)s[end])) end--;
    if (start > end) return "";
    return s.substr(start, end - start + 1);
}

bool containsStr(const string& text, const string& sub) {
    if (sub.empty()) return false;
    return text.find(sub) != string::npos;
}

bool startsWithStr(const string& text, const string& prefix) {
    if (text.length() < prefix.length()) return false;
    return text.substr(0, prefix.length()) == prefix;
}

int countChar(const string& s, char target) {
    int c = 0;
    for (int i = 0; i < (int)s.length(); i++) {
        if (s[i] == target) c++;
    }
    return c;
}

void addFinding(Finding arr[], int& count, int maxSize, int pts, const string& msg) {
    if (count < maxSize) {
        arr[count].points = pts;
        arr[count].reason = msg;
        count++;
    }
}

void addNote(string notes[], int& noteCount, int maxNotes, const string& msg) {
    if (noteCount < maxNotes) {
        notes[noteCount] = msg;
        noteCount++;
    }
}

// String ko delimiter characters par tod kar fixed array mein rakhna
int splitToArray(const string& text, const string& delims, string parts[], int maxParts) {
    int count = 0;
    string current = "";

    for (int i = 0; i < (int)text.length(); i++) {
        char ch = text[i];
        if (delims.find(ch) != string::npos) {
            if (!current.empty() && count < maxParts) {
                parts[count] = current;
                count++;
            }
            current = "";
        }
        else {
            current += ch;
        }
    }
    if (!current.empty() && count < maxParts) {
        parts[count] = current;
        count++;
    }
    return count;
}

// -------------------- URL Parsing & Domain Helpers --------------------

UrlInfo parseUrl(string raw) {
    UrlInfo u;
    u.valid = false;
    raw = trimStr(raw);

    int schemeEnd = (int)raw.find("://");
    if (schemeEnd == (int)string::npos || schemeEnd == 0) return u;

    u.scheme = toLowerStr(raw.substr(0, schemeEnd));
    if (u.scheme != "http" && u.scheme != "https") return u;

    int authStart = schemeEnd + 3;
    int pathStart = (int)raw.find_first_of("/?#", authStart);

    string authority;
    if (pathStart == (int)string::npos) {
        authority = raw.substr(authStart);
        u.rest = "";
    }
    else {
        authority = raw.substr(authStart, pathStart - authStart);
        u.rest = raw.substr(pathStart);
    }

    int atPos = (int)authority.rfind('@');
    string hostPort = authority;
    if (atPos != (int)string::npos) {
        u.userinfo = authority.substr(0, atPos);
        hostPort = authority.substr(atPos + 1);
    }

    int colonPos = (int)hostPort.rfind(':');
    if (colonPos != (int)string::npos) {
        u.port = hostPort.substr(colonPos + 1);
        hostPort = hostPort.substr(0, colonPos);
    }

    u.host = toLowerStr(hostPort);
    if (u.host.empty()) return u;

    u.valid = true;
    return u;
}

// Check IPv4 (e.g. 192.168.1.1 where each number is 0-255)
bool isIPv4(const string& host) {
    string octets[6];
    int n = splitToArray(host, ".", octets, 6);
    if (n != 4 || countChar(host, '.') != 3) return false;

    for (int i = 0; i < 4; i++) {
        if (octets[i].empty() || octets[i].length() > 3) return false;
        int val = 0;
        for (int j = 0; j < (int)octets[i].length(); j++) {
            if (!isdigit((unsigned char)octets[i][j])) return false;
            val = val * 10 + (octets[i][j] - '0');
        }
        if (val > 255) return false;
    }
    return true;
}

// Asli registrable domain nikalna (e.g., "login.paypal.com.evil.net" -> "evil.net")
string getRegistrableDomain(const string& host) {
    if (isIPv4(host)) return host;

    const int SUFFIX_COUNT = 8;
    string twoPartSuffixes[SUFFIX_COUNT] = {
        "co.uk", "org.uk", "com.au", "co.in",
        "com.pk", "gov.pk", "edu.pk", "co.jp"
    };

    string labels[15];
    int count = splitToArray(host, ".", labels, 15);
    if (count <= 2) return host;

    string lastTwo = labels[count - 2] + "." + labels[count - 1];
    int take = 2;
    for (int i = 0; i < SUFFIX_COUNT; i++) {
        if (lastTwo == twoPartSuffixes[i]) {
            take = 3;
            break;
        }
    }

    if (count < take) return host;
    string result = "";
    for (int i = count - take; i < count; i++) {
        if (!result.empty()) result += ".";
        result += labels[i];
    }
    return result;
}

// Subdomain levels count karna
int getSubdomainCount(const string& host) {
    if (isIPv4(host)) return 0;
    string dummy[15];
    int totalLabels = splitToArray(host, ".", dummy, 15);
    int regLabels = splitToArray(getRegistrableDomain(host), ".", dummy, 15);
    return (totalLabels > regLabels) ? (totalLabels - regLabels) : 0;
}

// -------------------- STAGE 1: Static & Lexical Analysis --------------------

string normalizeLookalikes(string s) {
    for (int i = 0; i < (int)s.length(); i++) {
        if (s[i] == '0') s[i] = 'o';
        else if (s[i] == '1') s[i] = 'l';
        else if (s[i] == '3') s[i] = 'e';
        else if (s[i] == '5' || s[i] == '$') s[i] = 's';
    }
    int pos = (int)s.find("rn");
    while (pos != (int)string::npos) {
        s.replace(pos, 2, "m");
        pos = (int)s.find("rn");
    }
    return s;
}

// Simple typosquatting check: kya do words mein 1 character ka farq hai?
bool isOneCharTypo(const string& a, const string& b) {
    int lenA = (int)a.length();
    int lenB = (int)b.length();
    int diffLen = lenA - lenB;
    if (diffLen < 0) diffLen = -diffLen;
    if (diffLen > 1) return false;

    // Same length: 1 letter replacement (e.g. "paypol" vs "paypal")
    if (lenA == lenB) {
        int mismatch = 0;
        for (int i = 0; i < lenA; i++) {
            if (a[i] != b[i]) mismatch++;
        }
        return mismatch == 1;
    }

    // 1 extra or missing letter (e.g. "paypall" or "paypl" vs "paypal")
    const string& longer = (lenA > lenB) ? a : b;
    const string& shorter = (lenA > lenB) ? b : a;
    int i = 0, j = 0, skips = 0;
    while (i < (int)longer.length() && j < (int)shorter.length()) {
        if (longer[i] == shorter[j]) {
            i++;
            j++;
        }
        else {
            skips++;
            i++;
            if (skips > 1) return false;
        }
    }
    return true;
}

void checkBrandAbuse(const UrlInfo& u, Finding findings[], int& count, int maxCount) {
    const int BRAND_COUNT = 12;
    string brands[BRAND_COUNT] = {
        "paypal", "google", "netflix", "amazon", "microsoft", "apple",
        "facebook", "instagram", "github", "whatsapp", "outlook", "bank"
    };

    string regDomain = getRegistrableDomain(u.host);
    string regParts[5];
    int regCount = splitToArray(regDomain, ".", regParts, 5);
    string mainBrandLabel = (regCount > 0) ? regParts[0] : regDomain;

    string tokens[20];
    int tokenCount = splitToArray(u.host, ".-", tokens, 20);

    for (int b = 0; b < BRAND_COUNT; b++) {
        string brand = brands[b];
        for (int t = 0; t < tokenCount; t++) {
            string tok = tokens[t];
            if ((int)tok.length() < 4) continue;

            if (tok == brand) {
                if (mainBrandLabel != brand) {
                    addFinding(findings, count, maxCount, 30,
                        "Brand '" + brand + "' appears in host, but real domain is '" + regDomain + "'");
                }
                break;
            }

            if (normalizeLookalikes(tok) == brand) {
                addFinding(findings, count, maxCount, 35,
                    "Token '" + tok + "' mimics '" + brand + "' using look-alike characters");
                break;
            }

            if (isOneCharTypo(tok, brand)) {
                addFinding(findings, count, maxCount, 35,
                    "Token '" + tok + "' is 1-letter typo of '" + brand + "' (typosquatting)");
                break;
            }
        }
    }
}

void runStage1(const string& rawUrl, const UrlInfo& u, Finding findings[], int& count, int maxCount) {
    const int KW_COUNT = 10;
    string keywords[KW_COUNT] = {
        "login", "signin", "verify", "secure", "account",
        "update", "confirm", "banking", "password", "wallet"
    };

    // 1. Raw IP address
    if (isIPv4(u.host)) {
        addFinding(findings, count, maxCount, 30, "Host is a raw IP address (" + u.host + ")");
    }

    // 2. '@' userinfo trick
    if (!u.userinfo.empty()) {
        addFinding(findings, count, maxCount, 25,
            "URL contains '@' userinfo ('" + u.userinfo + "@'); actual host is '" + u.host + "'");
    }
    else if (containsStr(u.rest, "@")) {
        addFinding(findings, count, maxCount, 5, "'@' character found in URL path/query");
    }

    // 3. Excessive subdomains
    int subs = getSubdomainCount(u.host);
    if (subs >= 3) {
        addFinding(findings, count, maxCount, 15, "Too many subdomains (" + to_string(subs) + " levels)");
    }

    // 4. URL length
    if ((int)rawUrl.length() > 100) {
        addFinding(findings, count, maxCount, 15, "Very long URL (" + to_string(rawUrl.length()) + " chars)");
    }
    else if ((int)rawUrl.length() > 75) {
        addFinding(findings, count, maxCount, 8, "Long URL (" + to_string(rawUrl.length()) + " chars)");
    }

    // 5. Many hyphens
    int hyphens = countChar(u.host, '-');
    if (hyphens >= 3) {
        addFinding(findings, count, maxCount, 10, "Host has many hyphens (" + to_string(hyphens) + ")");
    }

    // 6. Punycode
    if (containsStr(u.host, "xn--")) {
        addFinding(findings, count, maxCount, 15, "Host uses punycode ('xn--')");
    }

    // 7. Unencrypted HTTP
    if (u.scheme == "http") {
        addFinding(findings, count, maxCount, 10, "Uses insecure HTTP instead of HTTPS");
    }

    // 8. Non-standard port
    if (!u.port.empty() && u.port != "80" && u.port != "443") {
        addFinding(findings, count, maxCount, 8, "Non-standard port :" + u.port);
    }

    // 9. Multiple credential keywords
    string fullLow = toLowerStr(u.host + u.rest);
    int kwHits = 0;
    string matchedWords = "";
    for (int i = 0; i < KW_COUNT; i++) {
        if (containsStr(fullLow, keywords[i])) {
            kwHits++;
            if (!matchedWords.empty()) matchedWords += ", ";
            matchedWords += keywords[i];
        }
    }
    if (kwHits >= 2) {
        addFinding(findings, count, maxCount, 10, "Multiple bait keywords in URL: " + matchedWords);
    }

    // 10. Brand impersonation / typosquatting
    if (!isIPv4(u.host)) {
        checkBrandAbuse(u, findings, count, maxCount);
    }
}

// -------------------- STAGE 2: Network / Redirect / TLS Analysis --------------------

void runStage2(const UrlInfo& original, const NetworkInfo& net,
    Finding findings[], int& count, int maxCount,
    string notes[], int& noteCount, int maxNotes) {
    if (!net.dnsResolved) {
        addFinding(findings, count, maxCount, 15, "DNS failed: domain did not resolve");
        return;
    }
    if (!net.sslValid && original.scheme == "https") {
        addFinding(findings, count, maxCount, 25, "TLS/SSL certificate check failed");
    }

    if (!net.serverIp.empty()) addNote(notes, noteCount, maxNotes, "Server IP: " + net.serverIp);
    addNote(notes, noteCount, maxNotes, "Redirects followed: " + to_string(net.redirectCount));

    if (net.redirectCount >= 5) {
        addFinding(findings, count, maxCount, 25, "Long redirect chain (" + to_string(net.redirectCount) + " hops)");
    }
    else if (net.redirectCount >= 3) {
        addFinding(findings, count, maxCount, 15, "Multiple redirects (" + to_string(net.redirectCount) + " hops)");
    }

    if (!net.finalUrl.empty()) {
        addNote(notes, noteCount, maxNotes, "Landing URL: " + net.finalUrl);
        UrlInfo landing = parseUrl(net.finalUrl);
        if (landing.valid) {
            string origReg = getRegistrableDomain(original.host);
            string landReg = getRegistrableDomain(landing.host);
            if (origReg != landReg) {
                addFinding(findings, count, maxCount, 15,
                    "Redirected to a different domain ('" + landReg + "' vs '" + origReg + "')");
            }
            if (original.scheme == "https" && landing.scheme == "http") {
                addFinding(findings, count, maxCount, 15, "Redirect downgraded HTTPS to HTTP");
            }
            if (isIPv4(landing.host)) {
                addFinding(findings, count, maxCount, 20, "Redirect ended on a raw IP address");
            }
        }
    }
}

// -------------------- STAGE 3: HTML DOM & Form Inspection --------------------

// HTML tag se attribute value nikalna, e.g. action="https://evil.com"
string extractHtmlAttr(const string& tag, const string& attrName) {
    string lowTag = toLowerStr(tag);
    string key = toLowerStr(attrName) + "=";
    int pos = (int)lowTag.find(key);
    if (pos == (int)string::npos) return "";

    int i = pos + (int)key.length();
    while (i < (int)tag.length() && isspace((unsigned char)tag[i])) i++;
    if (i >= (int)tag.length()) return "";

    if (tag[i] == '"' || tag[i] == '\'') {
        char quote = tag[i];
        int endQuote = (int)tag.find(quote, i + 1);
        if (endQuote == (int)string::npos) return tag.substr(i + 1);
        return tag.substr(i + 1, endQuote - i - 1);
    }

    int endSpace = (int)tag.find_first_of(" \t\r\n>", i);
    if (endSpace == (int)string::npos) return tag.substr(i);
    return tag.substr(i, endSpace - i);
}

int countPasswordFields(const string& html) {
    string low = toLowerStr(html);
    int total = 0;
    int pos = 0;
    while ((pos = (int)low.find("<input", pos)) != (int)string::npos) {
        int endTag = (int)low.find('>', pos);
        if (endTag == (int)string::npos) break;
        string tag = html.substr(pos, endTag - pos + 1);
        string typeVal = toLowerStr(trimStr(extractHtmlAttr(tag, "type")));
        if (typeVal == "password") total++;
        pos = endTag + 1;
    }
    return total;
}

void inspectFormAction(const string& actionRaw, const UrlInfo& page,
    Finding findings[], int& count, int maxCount) {
    string action = trimStr(actionRaw);
    string low = toLowerStr(action);
    if (action.empty() || action == "#") return;

    if (startsWithStr(low, "javascript:")) {
        addFinding(findings, count, maxCount, 8, "Password form submits via javascript: handler");
        return;
    }
    if (startsWithStr(low, "data:")) {
        addFinding(findings, count, maxCount, 30, "Password form action uses data: URI");
        return;
    }
    if (startsWithStr(low, "mailto:")) {
        addFinding(findings, count, maxCount, 40, "Password form sends credentials via mailto:");
        return;
    }

    string fullAction = "";
    if (startsWithStr(low, "http://") || startsWithStr(low, "https://")) {
        fullAction = action;
    }
    else if (startsWithStr(low, "//")) {
        fullAction = page.scheme + ":" + action;
    }
    else {
        return; // relative internal path
    }

    UrlInfo target = parseUrl(fullAction);
    if (!target.valid) return;

    string pageDomain = getRegistrableDomain(page.host);
    string targetDomain = getRegistrableDomain(target.host);

    if (targetDomain != pageDomain) {
        addFinding(findings, count, maxCount, 40,
            "Password form posts to DIFFERENT domain ('" + targetDomain + "' vs '" + pageDomain + "')");
    }
    if (isIPv4(target.host)) {
        addFinding(findings, count, maxCount, 20, "Password form posts to a raw IP address");
    }
    if (target.scheme == "http" && page.scheme == "https") {
        addFinding(findings, count, maxCount, 15, "Password form downgrades from HTTPS to HTTP");
    }
}

void runStage3(const string& html, const UrlInfo& page,
    Finding findings[], int& count, int maxCount,
    string notes[], int& noteCount, int maxNotes) {
    if (html.empty()) {
        addNote(notes, noteCount, maxNotes, "Stage 3 DOM check skipped (no HTML sample provided)");
        return;
    }

    string low = toLowerStr(html);
    int formsWithPw = 0;
    int pwInForms = 0;
    int pos = 0;

    while ((pos = (int)low.find("<form", pos)) != (int)string::npos) {
        int tagEnd = (int)low.find('>', pos);
        if (tagEnd == (int)string::npos) break;

        string formTag = html.substr(pos, tagEnd - pos + 1);
        int formClose = (int)low.find("</form", tagEnd);
        if (formClose == (int)string::npos) formClose = (int)low.length();

        string innerHtml = html.substr(tagEnd + 1, formClose - tagEnd - 1);
        int pw = countPasswordFields(innerHtml);
        if (pw > 0) {
            formsWithPw++;
            pwInForms += pw;
            inspectFormAction(extractHtmlAttr(formTag, "action"), page, findings, count, maxCount);
        }
        pos = (formClose > tagEnd + 1) ? formClose : (tagEnd + 1);
    }

    int totalPw = countPasswordFields(html);
    addNote(notes, noteCount, maxNotes, "Password inputs found: " + to_string(totalPw));

    if (formsWithPw > 0) {
        addFinding(findings, count, maxCount, 10, "Page contains a password login form");
    }
    if (totalPw > pwInForms) {
        addFinding(findings, count, maxCount, 8, "Password field found outside <form> (JS submission)");
    }
    if (formsWithPw > 0 && containsStr(low, "<iframe") && containsStr(low, "display:none")) {
        addFinding(findings, count, maxCount, 10, "Hidden iframe found alongside password form");
    }
}

// -------------------- Report Builder & GUI Callback --------------------

int calculateScore(const Finding findings[], int count) {
    int total = 0;
    for (int i = 0; i < count; i++) {
        total += findings[i].points;
    }
    return (total > 100) ? 100 : total;
}

string formatFinalReport(const string& url, const Finding findings[], int fCount,
    const string notes[], int nCount) {
    int score = calculateScore(findings, fCount);
    ostringstream out;

    out << "Target URL : " << url << "\n";
    out << "Risk Score : " << score << " / 100\n";

    if (score >= 60) {
        out << "Verdict    : HIGH (likely phishing)\n";
    }
    else if (score >= 30) {
        out << "Verdict    : MEDIUM (suspicious)\n";
    }
    else {
        out << "Verdict    : LOW (no strong indicators)\n";
    }

    out << "-------------------- Reasoning --------------------\n";
    if (fCount == 0) {
        out << "  (no risk indicators triggered)\n";
    }
    else {
        for (int i = 0; i < fCount; i++) {
            out << "  [+" << findings[i].points << "] " << findings[i].reason << "\n";
        }
    }

    if (nCount > 0) {
        out << "---------------------- Notes ----------------------\n";
        for (int i = 0; i < nCount; i++) {
            out << "  - " << notes[i] << "\n";
        }
    }
    return out.str();
}

// GUI ke "Scan URL" button par ye function chalega
string analyzeUrlForGui(const string& rawInput) {
    string target = trimStr(rawInput);
    if (!containsStr(target, "://")) {
        target = "http://" + target;
    }

    UrlInfo parsed = parseUrl(target);
    if (!parsed.valid) {
        return "Could not parse a valid http/https URL.";
    }

    const int MAX_ITEMS = 30;
    Finding findings[MAX_ITEMS];
    string notes[MAX_ITEMS];
    int findingCount = 0;
    int noteCount = 0;

    // Stage 1: Static & Lexical Analysis
    runStage1(target, parsed, findings, findingCount, MAX_ITEMS);

    // Stage 2: Network / Redirect metadata (offline-safe demo values)
    NetworkInfo net;
    net.dnsResolved = true;
    net.sslValid = (parsed.scheme == "https");
    net.redirectCount = 0;
    net.finalUrl = target;
    net.serverIp = "Offline Mode (No Live Socket)";
    net.htmlBody = "";

    runStage2(parsed, net, findings, findingCount, MAX_ITEMS, notes, noteCount, MAX_ITEMS);

    // Stage 3: HTML DOM & Form Inspection
    UrlInfo landing = parseUrl(net.finalUrl);
    runStage3(net.htmlBody, landing.valid ? landing : parsed, findings, findingCount, MAX_ITEMS, notes, noteCount, MAX_ITEMS);

    return formatFinalReport(target, findings, findingCount, notes, noteCount);
}

int main() {
    showPhishGuiWindow(analyzeUrlForGui);
    return 0;
}