#ifndef GUI_WINDOW_H
#define GUI_WINDOW_H

#include <string>

// Callback function type: GUI is function ko call karke report text legi
typedef std::string(*AnalyzeUrlFunc)(const std::string& rawUrl);

// Separate modern GUI window open karne ka function
void showPhishGuiWindow(AnalyzeUrlFunc analyzer);

#endif