#include "gui_window.h"
#include <windows.h>
#include <string>

namespace {
    constexpr int ID_EDIT_URL = 101;
    constexpr int ID_BTN_CHECK = 102;
    constexpr int ID_EDIT_RESULT = 103;
    constexpr int ID_BTN_CLEAR = 104;
    constexpr int ID_SCORE_BAR = 105;
    constexpr int ID_BTN_SAMPLE_PHISH = 106;
    constexpr int ID_BTN_SAMPLE_SAFE = 107;

    AnalyzeUrlFunc g_analyzer = nullptr;
    HWND g_hEditUrl = nullptr;
    HWND g_hEditResult = nullptr;
    HWND g_hScoreBar = nullptr;

    int g_riskScore = 0;  // 0 to 100

    HFONT g_hFontTitle = nullptr;
    HFONT g_hFontSub = nullptr;
    HFONT g_hFontUi = nullptr;
    HFONT g_hFontMono = nullptr;

    HBRUSH g_hBrushBg = nullptr;
    HBRUSH g_hBrushCard = nullptr;
    HBRUSH g_hBrushInput = nullptr;
    HBRUSH g_hBrushWindowBg = nullptr;

    // Safe conversion: pehle UTF-8 try karta hai, fail/garble ho to system ANSI (CP_ACP) use karta hai
    std::wstring toWideSafe(const std::string& str) {
        if (str.empty()) return L"";

        int lenUtf8 = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, str.c_str(), -1, nullptr, 0);
        if (lenUtf8 > 0) {
            std::wstring wide(lenUtf8 - 1, L'\0');
            MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, str.c_str(), -1, &wide[0], lenUtf8);
            return wide;
        }

        int lenAnsi = MultiByteToWideChar(CP_ACP, 0, str.c_str(), -1, nullptr, 0);
        if (lenAnsi <= 0) return L"";
        std::wstring wideAnsi(lenAnsi - 1, L'\0');
        MultiByteToWideChar(CP_ACP, 0, str.c_str(), -1, &wideAnsi[0], lenAnsi);
        return wideAnsi;
    }

    std::string toNarrowSafe(const std::wstring& wstr) {
        if (wstr.empty()) return "";
        int len = WideCharToMultiByte(CP_ACP, 0, wstr.c_str(), -1, nullptr, 0, nullptr, nullptr);
        if (len <= 0) return "";
        std::string narrow(len - 1, '\0');
        WideCharToMultiByte(CP_ACP, 0, wstr.c_str(), -1, &narrow[0], len, nullptr, nullptr);
        return narrow;
    }

    // Multiline EDIT box ke liye '\n' ko "\r\n" mein badalna
    std::wstring formatMultiline(const std::string& text) {
        std::wstring w = toWideSafe(text);
        std::wstring out;
        out.reserve(w.size() + 32);
        for (size_t i = 0; i < w.size(); ++i) {
            if (w[i] == L'\n' && (i == 0 || w[i - 1] != L'\r')) {
                out += L"\r\n";
            }
            else {
                out += w[i];
            }
        }
        return out;
    }

    // Report mein "Risk Score : XX / 100" se number nikalna
    int extractScoreFromReport(const std::string& report) {
        size_t pos = report.find("Risk Score :");
        if (pos == std::string::npos) return 0;

        pos += 12;
        while (pos < report.size() && (report[pos] == ' ' || report[pos] == '\t')) {
            ++pos;
        }

        int num = 0;
        bool hasDigit = false;
        while (pos < report.size() && report[pos] >= '0' && report[pos] <= '9') {
            hasDigit = true;
            num = num * 10 + (report[pos] - '0');
            ++pos;
        }

        if (!hasDigit) return 0;
        if (num < 0) return 0;
        if (num > 100) return 100;
        return num;
    }

    void setRiskScore(int score) {
        if (score < 0) score = 0;
        if (score > 100) score = 100;
        g_riskScore = score;
        if (g_hScoreBar) {
            InvalidateRect(g_hScoreBar, nullptr, TRUE);
        }
    }

    void handleCheckClick(HWND hwnd) {
        wchar_t buf[1024];
        GetWindowTextW(g_hEditUrl, buf, 1024);
        std::string urlInput = toNarrowSafe(buf);

        if (urlInput.empty()) {
            MessageBoxW(hwnd, L"Please enter a URL to scan.", L"URL Required", MB_ICONWARNING | MB_OK);
            return;
        }

        if (g_analyzer != nullptr) {
            std::string report = g_analyzer(urlInput);
            int score = extractScoreFromReport(report);
            setRiskScore(score);
            SetWindowTextW(g_hEditResult, formatMultiline(report).c_str());
        }
    }

    void handleClearClick() {
        SetWindowTextW(g_hEditUrl, L"");
        SetWindowTextW(g_hEditResult, L"");
        setRiskScore(0);
    }

    // Visual Risk Score Bar (0 to 100)
    LRESULT CALLBACK ScoreBarProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
        switch (msg) {
        case WM_PAINT: {
            PAINTSTRUCT ps;
            HDC hdc = BeginPaint(hwnd, &ps);

            RECT rc;
            GetClientRect(hwnd, &rc);

            // Track background
            HBRUSH trackBrush = CreateSolidBrush(RGB(30, 41, 59));
            FillRect(hdc, &rc, trackBrush);
            DeleteObject(trackBrush);

            // Segmented ticks (25, 50, 75) for modern meter feel
            int w = rc.right - rc.left;
            int h = rc.bottom - rc.top;
            HPEN tickPen = CreatePen(PS_DOT, 1, RGB(71, 85, 105));
            HPEN oldTick = (HPEN)SelectObject(hdc, tickPen);
            for (int pct = 25; pct <= 75; pct += 25) {
                int x = (w * pct) / 100;
                MoveToEx(hdc, x, 2, nullptr);
                LineTo(hdc, x, h - 2);
            }
            SelectObject(hdc, oldTick);
            DeleteObject(tickPen);

            // Active fill bar
            int fillW = (w * g_riskScore) / 100;
            COLORREF fillColor = RGB(22, 163, 74);     // Green: Low Risk
            std::wstring statusText = L"LOW RISK";

            if (g_riskScore >= 60) {
                fillColor = RGB(220, 38, 38);        // Red: High Risk
                statusText = L"HIGH RISK";
            }
            else if (g_riskScore >= 30) {
                fillColor = RGB(217, 119, 6);        // Amber: Medium Risk
                statusText = L"MEDIUM RISK";
            }

            if (fillW > 0) {
                RECT fillRc = { rc.left + 1, rc.top + 1, rc.left + fillW, rc.bottom - 1 };
                HBRUSH fillBrush = CreateSolidBrush(fillColor);
                FillRect(hdc, &fillRc, fillBrush);
                DeleteObject(fillBrush);
            }

            // Outer border
            HPEN borderPen = CreatePen(PS_SOLID, 1, RGB(100, 116, 139));
            HPEN oldBorder = (HPEN)SelectObject(hdc, borderPen);
            HBRUSH nullBrush = (HBRUSH)GetStockObject(NULL_BRUSH);
            HBRUSH oldBrush = (HBRUSH)SelectObject(hdc, nullBrush);
            Rectangle(hdc, rc.left, rc.top, rc.right, rc.bottom);
            SelectObject(hdc, oldBrush);
            SelectObject(hdc, oldBorder);
            DeleteObject(borderPen);

            // Score text
            std::wstring label = L"Risk Score: " + std::to_wstring(g_riskScore) + L" / 100  -  " + statusText;
            SetBkMode(hdc, TRANSPARENT);
            SetTextColor(hdc, RGB(248, 250, 252));
            HFONT oldFont = (HFONT)SelectObject(hdc, g_hFontUi ? g_hFontUi : GetStockObject(DEFAULT_GUI_FONT));
            DrawTextW(hdc, label.c_str(), -1, &rc, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
            SelectObject(hdc, oldFont);

            EndPaint(hwnd, &ps);
            return 0;
        }
        case WM_ERASEBKGND:
            return 1;
        }
        return DefWindowProcW(hwnd, msg, wParam, lParam);
    }

    LRESULT CALLBACK WndProc(HWND hwnd, UINT msg, WPARAM wParam, LPARAM lParam) {
        switch (msg) {
        case WM_CREATE: {
            g_hFontTitle = CreateFontW(
                24, 0, 0, 0, FW_BOLD, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
            );

            g_hFontSub = CreateFontW(
                14, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
            );

            g_hFontUi = CreateFontW(
                15, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, DEFAULT_PITCH | FF_SWISS, L"Segoe UI"
            );

            g_hFontMono = CreateFontW(
                15, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS, CLIP_DEFAULT_PRECIS,
                CLEARTYPE_QUALITY, FIXED_PITCH | FF_MODERN, L"Consolas"
            );

            g_hBrushBg = CreateSolidBrush(RGB(15, 23, 42));        // Slate 900
            g_hBrushCard = CreateSolidBrush(RGB(30, 41, 59));      // Slate 800
            g_hBrushInput = CreateSolidBrush(RGB(51, 65, 85));     // Slate 700

            // Top Brand Header
            HWND hTitle = CreateWindowW(
                L"STATIC", L"URL Eye  |  Phishing URL Detection System",
                WS_CHILD | WS_VISIBLE,
                24, 16, 560, 30, hwnd, nullptr, nullptr, nullptr
            );
            SendMessageW(hTitle, WM_SETFONT, (WPARAM)g_hFontTitle, TRUE);

            HWND hSub = CreateWindowW(
                L"STATIC", L"Rule-based URL & domain risk inspection with visual threat meter",
                WS_CHILD | WS_VISIBLE,
                24, 46, 560, 20, hwnd, nullptr, nullptr, nullptr
            );
            SendMessageW(hSub, WM_SETFONT, (WPARAM)g_hFontSub, TRUE);

            // URL Input Section
            HWND hLblUrl = CreateWindowW(
                L"STATIC", L"Target URL",
                WS_CHILD | WS_VISIBLE,
                24, 78, 160, 20, hwnd, nullptr, nullptr, nullptr
            );
            SendMessageW(hLblUrl, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);

            g_hEditUrl = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", L"http://paypa1-secure-login.com@evil-host.net/verify",
                WS_CHILD | WS_VISIBLE | WS_BORDER | ES_AUTOHSCROLL,
                24, 102, 412, 32, hwnd, (HMENU)ID_EDIT_URL, nullptr, nullptr
            );
            SendMessageW(g_hEditUrl, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);

            HWND hBtnScan = CreateWindowW(
                L"BUTTON", L"Scan URL",
                WS_CHILD | WS_VISIBLE | BS_DEFPUSHBUTTON,
                446, 101, 104, 34, hwnd, (HMENU)ID_BTN_CHECK, nullptr, nullptr
            );
            SendMessageW(hBtnScan, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);

            HWND hBtnClear = CreateWindowW(
                L"BUTTON", L"Clear",
                WS_CHILD | WS_VISIBLE,
                558, 101, 76, 34, hwnd, (HMENU)ID_BTN_CLEAR, nullptr, nullptr
            );
            SendMessageW(hBtnClear, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);

            // Quick Sample Buttons for easy testing/demo
            HWND hBtnPhish = CreateWindowW(
                L"BUTTON", L"Load Phishing Sample",
                WS_CHILD | WS_VISIBLE,
                24, 144, 175, 28, hwnd, (HMENU)ID_BTN_SAMPLE_PHISH, nullptr, nullptr
            );
            SendMessageW(hBtnPhish, WM_SETFONT, (WPARAM)g_hFontSub, TRUE);

            HWND hBtnSafe = CreateWindowW(
                L"BUTTON", L"Load Safe Sample",
                WS_CHILD | WS_VISIBLE,
                208, 144, 155, 28, hwnd, (HMENU)ID_BTN_SAMPLE_SAFE, nullptr, nullptr
            );
            SendMessageW(hBtnSafe, WM_SETFONT, (WPARAM)g_hFontSub, TRUE);

            // Visual Risk Score Bar
            HWND hLblBar = CreateWindowW(
                L"STATIC", L"Threat Score Bar",
                WS_CHILD | WS_VISIBLE,
                24, 186, 200, 20, hwnd, nullptr, nullptr, nullptr
            );
            SendMessageW(hLblBar, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);

            WNDCLASSW barWc = {};
            barWc.lpfnWndProc = ScoreBarProc;
            barWc.hInstance = GetModuleHandleW(nullptr);
            barWc.lpszClassName = L"UrlEyeScoreBarClass";
            barWc.hCursor = LoadCursor(nullptr, IDC_ARROW);
            RegisterClassW(&barWc);

            g_hScoreBar = CreateWindowW(
                L"UrlEyeScoreBarClass", L"",
                WS_CHILD | WS_VISIBLE,
                24, 210, 610, 32, hwnd, (HMENU)ID_SCORE_BAR, nullptr, nullptr
            );

            // Detailed Report Output
            HWND hLblRep = CreateWindowW(
                L"STATIC", L"Analysis Report",
                WS_CHILD | WS_VISIBLE,
                24, 256, 200, 20, hwnd, nullptr, nullptr, nullptr
            );
            SendMessageW(hLblRep, WM_SETFONT, (WPARAM)g_hFontUi, TRUE);

            g_hEditResult = CreateWindowExW(
                WS_EX_CLIENTEDGE, L"EDIT", L"",
                WS_CHILD | WS_VISIBLE | WS_BORDER | ES_MULTILINE | ES_AUTOVSCROLL | ES_READONLY | WS_VSCROLL,
                24, 280, 610, 225, hwnd, (HMENU)ID_EDIT_RESULT, nullptr, nullptr
            );
            SendMessageW(g_hEditResult, WM_SETFONT, (WPARAM)g_hFontMono, TRUE);
            break;
        }
        case WM_CTLCOLORSTATIC: {
            HDC hdc = (HDC)wParam;
            HWND hCtrl = (HWND)lParam;
            SetBkMode(hdc, TRANSPARENT);
            if (hCtrl == g_hEditResult) {
                SetTextColor(hdc, RGB(226, 232, 240));
                return (LRESULT)g_hBrushCard;
            }
            SetTextColor(hdc, RGB(241, 245, 249));
            return (LRESULT)g_hBrushBg;
        }
        case WM_CTLCOLOREDIT: {
            HDC hdc = (HDC)wParam;
            HWND hCtrl = (HWND)lParam;
            if (hCtrl == g_hEditResult) {
                SetBkColor(hdc, RGB(30, 41, 59));
                SetTextColor(hdc, RGB(226, 232, 240));
                return (LRESULT)g_hBrushCard;
            }
            SetBkColor(hdc, RGB(51, 65, 85));
            SetTextColor(hdc, RGB(255, 255, 255));
            return (LRESULT)g_hBrushInput;
        }
        case WM_COMMAND: {
            int id = LOWORD(wParam);
            int code = HIWORD(wParam);
            if (id == ID_BTN_CHECK && code == BN_CLICKED) {
                handleCheckClick(hwnd);
            }
            else if (id == ID_BTN_CLEAR && code == BN_CLICKED) {
                handleClearClick();
            }
            else if (id == ID_BTN_SAMPLE_PHISH && code == BN_CLICKED) {
                SetWindowTextW(g_hEditUrl, L"http://paypa1-secure-login.com@evil-host.net/verify-account");
                handleCheckClick(hwnd);
            }
            else if (id == ID_BTN_SAMPLE_SAFE && code == BN_CLICKED) {
                SetWindowTextW(g_hEditUrl, L"https://www.example.com/courses");
                handleCheckClick(hwnd);
            }
            break;
        }
        case WM_DESTROY:
            if (g_hFontTitle) DeleteObject(g_hFontTitle);
            if (g_hFontSub) DeleteObject(g_hFontSub);
            if (g_hFontUi) DeleteObject(g_hFontUi);
            if (g_hFontMono) DeleteObject(g_hFontMono);
            if (g_hBrushBg) DeleteObject(g_hBrushBg);
            if (g_hBrushCard) DeleteObject(g_hBrushCard);
            if (g_hBrushInput) DeleteObject(g_hBrushInput);
            if (g_hBrushWindowBg) DeleteObject(g_hBrushWindowBg);
            PostQuitMessage(0);
            break;
        default:
            return DefWindowProcW(hwnd, msg, wParam, lParam);
        }
        return 0;
    }
}  // namespace

void showPhishGuiWindow(AnalyzeUrlFunc analyzer) {
    g_analyzer = analyzer;
    g_riskScore = 0;

    HINSTANCE hInstance = GetModuleHandleW(nullptr);
    const wchar_t CLASS_NAME[] = L"UrlEyeModernGuiClass";

    g_hBrushWindowBg = CreateSolidBrush(RGB(15, 23, 42));

    WNDCLASSW wc = {};
    wc.lpfnWndProc = WndProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = CLASS_NAME;
    wc.hbrBackground = g_hBrushWindowBg;
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);

    RegisterClassW(&wc);

    HWND hwnd = CreateWindowExW(
        0,
        CLASS_NAME,
        L"URL Eye — Phishing URL Detection System",
        WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX,
        CW_USEDEFAULT, CW_USEDEFAULT, 675, 565,
        nullptr, nullptr, hInstance, nullptr
    );

    if (!hwnd) return;

    ShowWindow(hwnd, SW_SHOW);
    UpdateWindow(hwnd);

    MSG msg = {};
    while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }
}