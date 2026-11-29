// WebJsonHook.inl -- translation of the game's web-API (JSON) screens.
// Included by PacketWarden.cpp (uses its Log, FindSignature and InstallHook).
//
// The in-game DQX shop and the town photo board top 10 get their text from a web
// API as UTF-8 JSON, not from game packets. Each has a response dispatcher,
//     __thiscall Dispatch(this, a1, headers, const char* body, uint32 len), ret 0x10
// which hands the JSON body to the screen. We hook their entries, send the body to
// the c# host over \\.\pipe\dqxclarity_web and, if it comes back translated,
// replace the body/len arguments on the stack before running the original.
//   native -> c#:  [u32 len][u32 kind][json]     kind = family << 16 | sub-kind
//   c# -> native:  [u8 0] | [u8 1][u32 len][json]
// Families: 0 shop (sub-kind = this+0x4C: 1 categories, 2 item list, 4 item detail),
//           1 photo board (the same dispatcher also receives the photos: only JSON is sent).
// No answer within WEB_TIMEOUT_MS, or any error: the original text is shown.
// The code holding the dispatchers is still encrypted at injection, so the
// signatures are retried every second for two minutes.

#define WEB_PIPE_NAME   L"\\\\.\\pipe\\dqxclarity_web"
#define WEB_TIMEOUT_MS  6000
#define WEB_FAMILIES    2

// "??" = bytes that change between builds (rel32, relocated addresses).
static const char* const WEB_SIGS[WEB_FAMILIES] = {
    // shop dispatcher
    "55 8B EC 53 56 57 8B 7D 0C 8B D9 8B 07 8B 30 3B F0 ?? ?? ?? ?? ?? ?? 66 ?? ?? ?? ?? 00 00 00 00 "
    "83 7E 24 0F 8D 46 10 8B 48 10 76 02 8B 00 6A 0C 68 ?? ?? ?? ?? 51",
    // photo board dispatcher
    "55 8B EC 83 EC 08 57 8B F9 8B 4D 08 8B 47 70 ?? ?? ?? ?? 00 00 00 00 00 00 ?? ?? ?? ?? 00 00 00 "
    "?? ?? ?? ?? 00 00 74 3B 83 F8 08 75 1F ?? ?? ?? ?? 00 00 74 2E 89 47 6C B0 01 ?? ?? ?? ?? C7 47 7C 7A 02 00 00 5F",
};

static void*            Orig_WebDispatch[WEB_FAMILIES] = { NULL, NULL };
static HANDLE           g_webPipe = INVALID_HANDLE_VALUE;
static CRITICAL_SECTION g_webLock;
static BYTE*            g_webBody[WEB_FAMILIES] = { NULL, NULL };   // translated body, kept until that screen's next response

static void WebClosePipe(void)
{
    if (g_webPipe != INVALID_HANDLE_VALUE) { CloseHandle(g_webPipe); g_webPipe = INVALID_HANDLE_VALUE; }
}

// Exactly len bytes, overlapped, with an overall deadline.
static BOOL WebIo(BOOL write, void* buf, DWORD len, DWORD deadline)
{
    for (DWORD off = 0; off < len; ) {
        OVERLAPPED ov = {0};
        ov.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
        if (!ov.hEvent) return FALSE;
        DWORD n = 0;
        BOOL ok = write ? WriteFile(g_webPipe, (BYTE*)buf + off, len - off, NULL, &ov)
                        : ReadFile(g_webPipe, (BYTE*)buf + off, len - off, NULL, &ov);
        if (!ok && GetLastError() != ERROR_IO_PENDING) { CloseHandle(ov.hEvent); return FALSE; }
        DWORD now = GetTickCount();
        if (WaitForSingleObject(ov.hEvent, (int)(deadline - now) > 0 ? deadline - now : 0) != WAIT_OBJECT_0) {
            CancelIoEx(g_webPipe, &ov);
            GetOverlappedResult(g_webPipe, &ov, &n, TRUE);
            CloseHandle(ov.hEvent);
            return FALSE;
        }
        BOOL done = GetOverlappedResult(g_webPipe, &ov, &n, FALSE);
        CloseHandle(ov.hEvent);
        if (!done || n == 0) return FALSE;
        off += n;
    }
    return TRUE;
}

static BOOL WebExchange(uint32_t kind, const BYTE* body, uint32_t len, BYTE** out, uint32_t* outLen)
{
    BOOL modified = FALSE;
    EnterCriticalSection(&g_webLock);
    if (g_webPipe == INVALID_HANDLE_VALUE)
        g_webPipe = CreateFileW(WEB_PIPE_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (g_webPipe != INVALID_HANDLE_VALUE) {
        DWORD deadline = GetTickCount() + WEB_TIMEOUT_MS;
        uint32_t hdr[2] = { len + 4, kind }, newLen = 0;
        BYTE flag = 0;
        if (!WebIo(TRUE, hdr, 8, deadline) || !WebIo(TRUE, (void*)body, len, deadline) || !WebIo(FALSE, &flag, 1, deadline)) {
            WebClosePipe();   // out of step: reconnect next time
        } else if (flag == 1) {
            BYTE* b = NULL;
            if (WebIo(FALSE, &newLen, 4, deadline) && newLen > 0 && newLen <= 0x100000 &&
                (b = (BYTE*)HeapAlloc(GetProcessHeap(), 0, newLen)) != NULL && WebIo(FALSE, b, newLen, deadline)) {
                *out = b; *outLen = newLen; modified = TRUE;
            } else {
                if (b) HeapFree(GetProcessHeap(), 0, b);
                WebClosePipe();
            }
        }
    }
    LeaveCriticalSection(&g_webLock);
    return modified;
}

// stack[0] = return address, [1] a1, [2] headers, [3] body, [4] len.
extern "C" void __stdcall WebJsonFilter(int family, uint32_t* stack, BYTE* thisptr)
{
    if (family < 0 || family >= WEB_FAMILIES) return;
    __try {
        uint32_t sub = 0;
        if (family == 0) {
            sub = *(uint32_t*)(thisptr + 0x4C);
            if (sub != 1 && sub != 2 && sub != 4) return;
        }
        const BYTE* body = (const BYTE*)(uintptr_t)stack[3];
        uint32_t len = stack[4], i = 0;
        if (!body || len < 2 || len > 0x100000) return;
        while (i < len && (body[i] == ' ' || body[i] == '\r' || body[i] == '\n' || body[i] == '\t')) i++;
        if (i >= len || (body[i] != '{' && body[i] != '[')) return;   // e.g. the photos (JPEG)
        BYTE* out = NULL; uint32_t outLen = 0;
        if (WebExchange(((uint32_t)family << 16) | sub, body, len, &out, &outLen)) {
            if (g_webBody[family]) HeapFree(GetProcessHeap(), 0, g_webBody[family]);
            g_webBody[family] = out;
            stack[3] = (uint32_t)(uintptr_t)out;
            stack[4] = outLen;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {}
}

#define WEB_STUB(F)                                               \
    __declspec(naked) static void H_WebDispatch##F()              \
    {                                                             \
        __asm pushad                                              \
        __asm pushfd                                              \
        __asm push ecx                                            \
        __asm lea  eax, [esp + 0x28]                              \
        __asm push eax                                            \
        __asm push F                                              \
        __asm call WebJsonFilter                                  \
        __asm popfd                                               \
        __asm popad                                               \
        __asm jmp  dword ptr [Orig_WebDispatch + F * 4]           \
    }
WEB_STUB(0)
WEB_STUB(1)
static void* const WEB_STUBS[WEB_FAMILIES] = { (void*)H_WebDispatch0, (void*)H_WebDispatch1 };

static DWORD WINAPI WebJsonInstallThread(LPVOID arg)
{
    MODULEINFO mi = *(MODULEINFO*)arg;
    HeapFree(GetProcessHeap(), 0, arg);
    BOOL done[WEB_FAMILIES] = { FALSE, FALSE };
    for (int attempt = 0, left = WEB_FAMILIES; attempt < 120 && left > 0; attempt++) {
        for (int f = 0; f < WEB_FAMILIES; f++) {
            if (done[f]) continue;
            std::vector<BYTE*> m;
            FindSignature((BYTE*)mi.lpBaseOfDll, mi.SizeOfImage, WEB_SIGS[f], m);
            if (m.empty()) continue;   // still encrypted
            if (m.size() == 1) Orig_WebDispatch[f] = InstallHook(m[0], WEB_STUBS[f]);
            char buf[96];
            wsprintfA(buf, Orig_WebDispatch[f] ? "[web] %s dispatcher hooked"
                                               : "[web] %s dispatcher signature matched %u times - not hooked",
                      f == 0 ? "shop" : "photo board", (unsigned)m.size());
            Log(buf);
            done[f] = TRUE; left--;
        }
        if (left > 0) Sleep(1000);
    }
    for (int f = 0; f < WEB_FAMILIES; f++)
        if (!done[f]) Log(f == 0 ? "[web] shop dispatcher not found - shop text stays Japanese"
                                 : "[web] photo board dispatcher not found - photo titles stay Japanese");
    return 0;
}

static void StartWebJsonHooks(const MODULEINFO* mi)
{
    InitializeCriticalSection(&g_webLock);
    MODULEINFO* copy = (MODULEINFO*)HeapAlloc(GetProcessHeap(), 0, sizeof(MODULEINFO));
    if (!copy) return;
    *copy = *mi;
    HANDLE h = CreateThread(NULL, 0, WebJsonInstallThread, copy, 0, NULL);
    if (h) CloseHandle(h);
}
