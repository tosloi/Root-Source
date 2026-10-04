#include "gui/App.hpp"
#include "report/LocationHandler.hpp"
#include <Windows.h>
int WINAPI WinMain(HINSTANCE, HINSTANCE, LPSTR, int) {
    if(report::HandleLocationCommandLine())return 0;
    gui::JavaApp app;
    if (!app.Initialize()) {
        MessageBoxW(nullptr, L"Could not initialize the scanner window or OpenGL.", L"Root - Root Scanner", MB_OK | MB_ICONERROR);
        return 1;
    }
    app.Run(); app.Shutdown(); return 0;
}
