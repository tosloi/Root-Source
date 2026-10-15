#include "gui/WebApp.hpp"
#include "report/LocationHandler.hpp"
#include <Windows.h>
int WINAPI WinMain(HINSTANCE instance, HINSTANCE, LPSTR, int) {
    if(report::HandleLocationCommandLine())return 0;
    gui::WebApp app;
    if (!app.Initialize(instance)) {
        app.Shutdown();
        return 1;
    }
    const int result=app.Run();app.Shutdown();return result;
}
