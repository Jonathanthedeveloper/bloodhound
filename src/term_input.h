#pragma once
#include <iostream>
#include <string>

#if defined(_WIN32)
#include <windows.h>
#else
#include <termios.h>
#include <unistd.h>
#include <cstdio>
#endif

// Read one line without echoing it to the terminal. When stdin is not a TTY
// (e.g. a pipe or test harness) it simply reads a line from stdin without
// printing the prompt, so scripts can still supply secrets safely via a pipe.
static inline bool read_secret_line(const char *prompt, std::string &out) {
    out.clear();
#if defined(_WIN32)
    HANDLE hIn = GetStdHandle(STD_INPUT_HANDLE);
    DWORD mode = 0;
    bool is_tty = hIn != INVALID_HANDLE_VALUE && GetConsoleMode(hIn, &mode);
    if (is_tty) {
        std::cerr << prompt << std::flush;
        SetConsoleMode(hIn, mode & ~(DWORD)ENABLE_ECHO_INPUT);
    }
    bool ok = (bool)std::getline(std::cin, out);
    if (is_tty) {
        SetConsoleMode(hIn, mode);
        std::cerr << "\n";
    }
#else
    int fd = STDIN_FILENO;
    bool is_tty = isatty(fd) == 1;
    struct termios oldt;
    bool changed = false;
    if (is_tty && tcgetattr(fd, &oldt) == 0) {
        struct termios newt = oldt;
        newt.c_lflag &= ~(tcflag_t)(ECHO);
        if (tcsetattr(fd, TCSANOW, &newt) == 0) changed = true;
    }
    if (is_tty) {
        std::cerr << prompt << std::flush;
    }
    bool ok = (bool)std::getline(std::cin, out);
    if (changed) tcsetattr(fd, TCSANOW, &oldt);
    if (is_tty) std::cerr << "\n";
#endif
    if (!out.empty() && out.back() == '\r') out.pop_back();
    return ok;
}
