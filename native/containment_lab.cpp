// WinAPI cooperative containment: only a worker this program creates.
// No OpenProcess, external PID, filesystem writes, or forced thread suspension.
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <atomic>
#include <iostream>
struct Context {
    HANDLE stop;
    HANDLE run;
    std::atomic<unsigned> ticks{0};
};
DWORD WINAPI worker(void* arg) {
    auto& context = *static_cast<Context*>(arg);
    HANDLE gates[]{context.stop, context.run};
    while (true) {
        DWORD state = WaitForMultipleObjects(2, gates, FALSE, INFINITE);
        if (state != WAIT_OBJECT_0 + 1) return 0;
        ++context.ticks;
        if (WaitForSingleObject(context.stop, 100) != WAIT_TIMEOUT) return 0;
    }
}
int main() {
    Context context{CreateEventW(nullptr, TRUE, FALSE, nullptr),
                    CreateEventW(nullptr, TRUE, TRUE, nullptr)};
    if (!context.stop || !context.run) {
        if (context.stop) CloseHandle(context.stop);
        if (context.run) CloseHandle(context.run);
        return 1;
    }
    HANDLE thread = CreateThread(nullptr, 0, worker, &context, 0, nullptr);
    if (!thread) { CloseHandle(context.stop); CloseHandle(context.run); return 1; }
    Sleep(700);
    std::cout << "Running heartbeat: " << context.ticks.load() << '\n';
    bool gate_ok = ResetEvent(context.run) != 0;
    Sleep(250); // allow the current cooperative unit to finish
    unsigned paused = context.ticks.load();
    Sleep(700);
    unsigned after = context.ticks.load();
    std::cout << "Containment checkpoint: " << paused << " -> " << after << '\n';
    bool resume_ok = SetEvent(context.run) != 0;
    Sleep(500);
    unsigned resumed = context.ticks.load();
    std::cout << "Resumed heartbeat: " << resumed << '\n';
    SetEvent(context.stop);
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread); CloseHandle(context.stop); CloseHandle(context.run);
    return (gate_ok && resume_ok && paused == after && resumed > after) ? 0 : 2;
}
