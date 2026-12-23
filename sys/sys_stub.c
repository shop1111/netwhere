// Process and clock helpers for netwhere (Win32, no elevation required).
#ifndef UNICODE
#define UNICODE
#endif
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <psapi.h>
#include <shellapi.h>
#include <sddl.h>
#include <shlobj.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "moonbit.h"

#pragma comment(lib, "advapi32.lib")
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "uuid.lib")

static moonbit_string_t wide_to_mbt(const WCHAR *s, int n) {
  moonbit_string_t m = moonbit_make_string(n, 0);
  memcpy(m, s, (size_t)n * 2);
  return m;
}

static WCHAR *mbt_to_wide(moonbit_string_t s) {
  int32_t n = Moonbit_array_length(s);
  WCHAR *buf = (WCHAR *)malloc(((size_t)n + 1) * 2);
  if (!buf) return NULL;
  memcpy(buf, s, (size_t)n * 2);
  buf[n] = 0;
  return buf;
}

// Drive-letter image path of a process, or "" when it cannot be opened.
moonbit_string_t nw_image_path(int32_t pid) {
  WCHAR buf[1024];
  DWORD n = 1024;
  HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
  if (!h) return moonbit_make_string(0, 0);
  BOOL ok = QueryFullProcessImageNameW(h, 0, buf, &n);
  CloseHandle(h);
  return ok ? wide_to_mbt(buf, (int)n) : moonbit_make_string(0, 0);
}

static int token_info(HANDLE proc, int *elevated, WCHAR *sid_out, size_t sid_cap) {
  HANDLE tok;
  if (!OpenProcessToken(proc, TOKEN_QUERY, &tok)) return 0;
  int ok = 1;
  if (elevated) {
    TOKEN_ELEVATION e;
    DWORD n;
    if (GetTokenInformation(tok, TokenElevation, &e, sizeof e, &n)) *elevated = e.TokenIsElevated ? 1 : 0;
    else ok = 0;
  }
  if (sid_out) {
    BYTE buf[256];
    DWORD n;
    sid_out[0] = 0;
    if (GetTokenInformation(tok, TokenUser, buf, sizeof buf, &n)) {
      LPWSTR s = NULL;
      if (ConvertSidToStringSidW(((TOKEN_USER *)buf)->User.Sid, &s)) {
        wcsncpy(sid_out, s, sid_cap - 1);
        sid_out[sid_cap - 1] = 0;
        LocalFree(s);
      } else ok = 0;
    } else ok = 0;
  }
  CloseHandle(tok);
  return ok;
}

// 1 elevated, 0 not, -1 unknown.
int32_t nw_is_elevated(void) {
  int e = -1;
  return token_info(GetCurrentProcess(), &e, NULL, 0) ? e : -1;
}

// 1 elevated, 0 not, -1 cannot open the process or its token.
int32_t nw_process_elevated(int32_t pid) {
  HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
  if (!h) return -1;
  int e = -1;
  int ok = token_info(h, &e, NULL, 0);
  CloseHandle(h);
  return ok ? e : -1;
}

// String SID of the process owner ("S-1-5-21-..."), or "".
moonbit_string_t nw_process_user_sid(int32_t pid) {
  HANDLE h = pid == 0 ? GetCurrentProcess()
                      : OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
  if (!h) return moonbit_make_string(0, 0);
  WCHAR sid[256];
  int ok = token_info(h, NULL, sid, 256);
  if (pid != 0) CloseHandle(h);
  return ok ? wide_to_mbt(sid, (int)wcslen(sid)) : moonbit_make_string(0, 0);
}

// Process creation time (FILETIME ticks), or 0.
int64_t nw_process_create_time(int32_t pid) {
  HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, (DWORD)pid);
  if (!h) return 0;
  FILETIME c, x, k, u;
  int64_t r = 0;
  if (GetProcessTimes(h, &c, &x, &k, &u)) r = ((int64_t)c.dwHighDateTime << 32) | c.dwLowDateTime;
  CloseHandle(h);
  return r;
}

int32_t nw_current_pid(void) { return (int32_t)GetCurrentProcessId(); }

// Current UTC time as FILETIME ticks (100 ns since 1601).
int64_t nw_now_filetime(void) {
  FILETIME ft;
  GetSystemTimePreciseAsFileTime(&ft);
  return ((int64_t)ft.dwHighDateTime << 32) | ft.dwLowDateTime;
}

// Offset of local time from UTC in minutes (for display only).
int32_t nw_utc_offset_minutes(void) {
  TIME_ZONE_INFORMATION tz;
  DWORD r = GetTimeZoneInformation(&tz);
  LONG bias = tz.Bias;
  if (r == TIME_ZONE_ID_DAYLIGHT) bias += tz.DaylightBias;
  else if (r == TIME_ZONE_ID_STANDARD) bias += tz.StandardBias;
  return (int32_t)-bias;
}

void nw_sleep_ms(int32_t ms) { Sleep((DWORD)ms); }

// out: cpu ms (user+kernel), private bytes, working set, peak working set
void nw_self_usage(int64_t *out) {
  FILETIME c, x, k, u;
  GetProcessTimes(GetCurrentProcess(), &c, &x, &k, &u);
  ULARGE_INTEGER kk, uu;
  kk.LowPart = k.dwLowDateTime; kk.HighPart = k.dwHighDateTime;
  uu.LowPart = u.dwLowDateTime; uu.HighPart = u.dwHighDateTime;
  out[0] = (int64_t)((kk.QuadPart + uu.QuadPart) / 10000);
  PROCESS_MEMORY_COUNTERS_EX pmc;
  memset(&pmc, 0, sizeof pmc);
  GetProcessMemoryInfo(GetCurrentProcess(), (PROCESS_MEMORY_COUNTERS *)&pmc, sizeof pmc);
  out[1] = (int64_t)pmc.PrivateUsage;
  out[2] = (int64_t)pmc.WorkingSetSize;
  out[3] = (int64_t)pmc.PeakWorkingSetSize;
}

// ---------------------------------------------------------------- child process
// One child at a time (trace runs one command). The child inherits this
// process's environment and console, and starts suspended so the collector
// can be told its pid before it makes any connection.

static HANDLE g_child = NULL;
static HANDLE g_child_thread = NULL;

// Returns the child pid, or -(Win32 error).
int32_t nw_spawn_suspended(moonbit_string_t cmdline) {
  WCHAR *buf = mbt_to_wide(cmdline);
  if (!buf) return -(int32_t)ERROR_OUTOFMEMORY;
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  memset(&si, 0, sizeof si);
  si.cb = sizeof si;
  memset(&pi, 0, sizeof pi);
  BOOL ok = CreateProcessW(NULL, buf, NULL, NULL, TRUE, CREATE_SUSPENDED, NULL, NULL, &si, &pi);
  free(buf);
  if (!ok) return -(int32_t)GetLastError();
  if (g_child) CloseHandle(g_child);
  if (g_child_thread) CloseHandle(g_child_thread);
  g_child = pi.hProcess;
  g_child_thread = pi.hThread;
  return (int32_t)pi.dwProcessId;
}

int32_t nw_resume_child(void) {
  if (!g_child_thread) return -1;
  DWORD r = ResumeThread(g_child_thread);
  CloseHandle(g_child_thread);
  g_child_thread = NULL;
  return r == (DWORD)-1 ? -(int32_t)GetLastError() : 0;
}

void nw_kill_child(void) {
  if (g_child) TerminateProcess(g_child, 1);
}

// 0 = exited, 1 = still running (after waiting up to ms)
int32_t nw_child_wait(int32_t ms) {
  if (!g_child) return 0;
  return WaitForSingleObject(g_child, (DWORD)ms) == WAIT_OBJECT_0 ? 0 : 1;
}

int32_t nw_child_exit_code(void) {
  DWORD code = 0;
  if (g_child) GetExitCodeProcess(g_child, &code);
  return (int32_t)code;
}

// Returns the raw command line of this process (for argument re-quoting).
moonbit_string_t nw_command_line(void) {
  LPWSTR s = GetCommandLineW();
  return wide_to_mbt(s, (int)wcslen(s));
}

// Value of an environment variable, or "" if unset.
moonbit_string_t nw_getenv(moonbit_string_t name) {
  WCHAR *n = mbt_to_wide(name);
  if (!n) return moonbit_make_string(0, 0);
  WCHAR buf[4096];
  DWORD r = GetEnvironmentVariableW(n, buf, 4096);
  free(n);
  if (r == 0 || r >= 4096) return moonbit_make_string(0, 0);
  return wide_to_mbt(buf, (int)r);
}

#include <stdio.h>
// Flushes stdio and exits with the given code.
void nw_exit(int32_t code) {
  fflush(stdout);
  fflush(stderr);
  ExitProcess((UINT)code);
}

#include <tlhelp32.h>
// All processes: u32 count, then count x { u32 pid, u32 ppid, u16 len, UTF-8 exe name }.
// Returns bytes written or -(Win32 error); -122 when the buffer is too small.
int32_t nw_process_list(uint8_t *out, int32_t cap) {
  HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snap == INVALID_HANDLE_VALUE) return -(int32_t)GetLastError();
  PROCESSENTRY32W pe;
  pe.dwSize = sizeof pe;
  int32_t len = 4;
  uint32_t count = 0;
  int overflow = 0;
  if (Process32FirstW(snap, &pe)) {
    do {
      char name[1024];
      int m = WideCharToMultiByte(CP_UTF8, 0, pe.szExeFile, -1, name, sizeof name, NULL, NULL);
      if (m > 0) m -= 1;  // drop the terminating NUL
      if (m < 0) m = 0;
      if (len + 10 + m > cap) { overflow = 1; break; }
      uint32_t pid = pe.th32ProcessID, ppid = pe.th32ParentProcessID;
      uint16_t n16 = (uint16_t)m;
      memcpy(out + len, &pid, 4);
      memcpy(out + len + 4, &ppid, 4);
      memcpy(out + len + 8, &n16, 2);
      memcpy(out + len + 10, name, (size_t)m);
      len += 10 + m;
      count++;
    } while (Process32NextW(snap, &pe));
  }
  CloseHandle(snap);
  if (overflow) return -122;
  memcpy(out, &count, 4);
  return len;
}

// Starts file with params elevated (one UAC prompt), waits, returns its exit
// code; -1223 when the user declined, -(error) on other failures.
int32_t nw_run_elevated(moonbit_string_t file, moonbit_string_t params) {
  WCHAR *f = mbt_to_wide(file);
  WCHAR *a = mbt_to_wide(params);
  if (!f || !a) { free(f); free(a); return -(int32_t)ERROR_OUTOFMEMORY; }
  SHELLEXECUTEINFOW sei;
  memset(&sei, 0, sizeof sei);
  sei.cbSize = sizeof sei;
  sei.fMask = SEE_MASK_NOCLOSEPROCESS | SEE_MASK_NOASYNC;
  sei.lpVerb = L"runas";
  sei.lpFile = f;
  sei.lpParameters = a;
  sei.nShow = SW_SHOWNORMAL;
  BOOL ok = ShellExecuteExW(&sei);
  DWORD err = ok ? 0 : GetLastError();
  free(f);
  free(a);
  if (!ok) return -(int32_t)err;
  if (!sei.hProcess) return 0;
  WaitForSingleObject(sei.hProcess, INFINITE);
  DWORD code = 0;
  GetExitCodeProcess(sei.hProcess, &code);
  CloseHandle(sei.hProcess);
  return (int32_t)code;
}

// Runs a command line to completion in this console; returns its exit code
// or -(Win32 error) when it could not start.
int32_t nw_run_wait(moonbit_string_t cmdline) {
  WCHAR *buf = mbt_to_wide(cmdline);
  if (!buf) return -(int32_t)ERROR_OUTOFMEMORY;
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  memset(&si, 0, sizeof si);
  si.cb = sizeof si;
  memset(&pi, 0, sizeof pi);
  BOOL ok = CreateProcessW(NULL, buf, NULL, NULL, TRUE, 0, NULL, NULL, &si, &pi);
  free(buf);
  if (!ok) return -(int32_t)GetLastError();
  CloseHandle(pi.hThread);
  WaitForSingleObject(pi.hProcess, INFINITE);
  DWORD code = 0;
  GetExitCodeProcess(pi.hProcess, &code);
  CloseHandle(pi.hProcess);
  return (int32_t)code;
}

// Detaches from the console (closes the window of a console started by the
// task scheduler). Output after this is discarded.
void nw_detach_console(void) { FreeConsole(); }

// A value under HKEY_CURRENT_USER\<subkey> as text: REG_SZ / REG_EXPAND_SZ
// as is, REG_DWORD in decimal; "" when missing or of another type.
moonbit_string_t nw_reg_user_value(moonbit_string_t subkey, moonbit_string_t name) {
  WCHAR *k = mbt_to_wide(subkey);
  WCHAR *n = mbt_to_wide(name);
  moonbit_string_t out = moonbit_make_string(0, 0);
  if (k && n) {
    BYTE buf[4096];
    DWORD type = 0, size = sizeof buf - 2;
    if (RegGetValueW(HKEY_CURRENT_USER, k, n, RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_RT_REG_DWORD | RRF_NOEXPAND,
                     &type, buf, &size) == ERROR_SUCCESS) {
      if (type == REG_DWORD && size >= 4) {
        // Decimal by hand: wsprintfW would pull in user32.lib.
        WCHAR num[16];
        int len = 0;
        DWORD v = *(DWORD *)buf;
        do {
          num[len++] = (WCHAR)(L'0' + v % 10);
          v /= 10;
        } while (v > 0);
        for (int i = 0; i < len / 2; i++) {
          WCHAR t = num[i];
          num[i] = num[len - 1 - i];
          num[len - 1 - i] = t;
        }
        out = wide_to_mbt(num, len);
      } else if (type == REG_SZ || type == REG_EXPAND_SZ) {
        WCHAR *s = (WCHAR *)buf;
        out = wide_to_mbt(s, (int)wcsnlen(s, size / 2));
      }
    }
  }
  free(k);
  free(n);
  return out;
}

// Runs a command line without a console window and waits; stdio is not
// inherited. For GUI processes (tray, UI). Exit code or -(Win32 error).
int32_t nw_run_hidden(moonbit_string_t cmdline) {
  WCHAR *buf = mbt_to_wide(cmdline);
  if (!buf) return -(int32_t)ERROR_OUTOFMEMORY;
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  memset(&si, 0, sizeof si);
  si.cb = sizeof si;
  memset(&pi, 0, sizeof pi);
  BOOL ok = CreateProcessW(NULL, buf, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &si, &pi);
  free(buf);
  if (!ok) return -(int32_t)GetLastError();
  CloseHandle(pi.hThread);
  WaitForSingleObject(pi.hProcess, INFINITE);
  DWORD code = 0;
  GetExitCodeProcess(pi.hProcess, &code);
  CloseHandle(pi.hProcess);
  return (int32_t)code;
}

// Starts a command line and does not wait. Returns its pid or -(Win32 error).
int32_t nw_spawn_detached(moonbit_string_t cmdline) {
  WCHAR *buf = mbt_to_wide(cmdline);
  if (!buf) return -(int32_t)ERROR_OUTOFMEMORY;
  STARTUPINFOW si;
  PROCESS_INFORMATION pi;
  memset(&si, 0, sizeof si);
  si.cb = sizeof si;
  memset(&pi, 0, sizeof pi);
  BOOL ok = CreateProcessW(NULL, buf, NULL, NULL, FALSE, CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP, NULL, NULL, &si, &pi);
  free(buf);
  if (!ok) return -(int32_t)GetLastError();
  CloseHandle(pi.hThread);
  CloseHandle(pi.hProcess);
  return (int32_t)pi.dwProcessId;
}

// Sets HKEY_CURRENT_USER\<subkey> <name> to a REG_SZ. Returns a Win32 error.
int32_t nw_reg_user_set(moonbit_string_t subkey, moonbit_string_t name, moonbit_string_t value) {
  WCHAR *k = mbt_to_wide(subkey);
  WCHAR *n = mbt_to_wide(name);
  WCHAR *v = mbt_to_wide(value);
  LSTATUS r = ERROR_OUTOFMEMORY;
  if (k && n && v) {
    r = RegSetKeyValueW(HKEY_CURRENT_USER, k, n, REG_SZ, v,
                        (DWORD)((wcslen(v) + 1) * sizeof(WCHAR)));
  }
  free(k);
  free(n);
  free(v);
  return (int32_t)r;
}

// Deletes HKEY_CURRENT_USER\<subkey> <name>; a missing value is success.
int32_t nw_reg_user_delete(moonbit_string_t subkey, moonbit_string_t name) {
  WCHAR *k = mbt_to_wide(subkey);
  WCHAR *n = mbt_to_wide(name);
  LSTATUS r = ERROR_OUTOFMEMORY;
  if (k && n) {
    r = RegDeleteKeyValueW(HKEY_CURRENT_USER, k, n);
    if (r == ERROR_FILE_NOT_FOUND) r = ERROR_SUCCESS;
  }
  free(k);
  free(n);
  return (int32_t)r;
}

// Whole file as bytes; an empty Bytes with *err set when it cannot be read.
static int32_t nw_last_read_error = 0;

moonbit_bytes_t nw_read_file(moonbit_string_t path) {
  WCHAR *p = mbt_to_wide(path);
  nw_last_read_error = 0;
  HANDLE h = p ? CreateFileW(p, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                             NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL)
               : INVALID_HANDLE_VALUE;
  free(p);
  if (h == INVALID_HANDLE_VALUE) {
    nw_last_read_error = (int32_t)GetLastError();
    return moonbit_make_bytes(0, 0);
  }
  LARGE_INTEGER size;
  if (!GetFileSizeEx(h, &size) || size.QuadPart > 64 * 1024 * 1024) {
    nw_last_read_error = ERROR_FILE_TOO_LARGE;
    CloseHandle(h);
    return moonbit_make_bytes(0, 0);
  }
  moonbit_bytes_t out = moonbit_make_bytes((int32_t)size.QuadPart, 0);
  DWORD got = 0, total = 0;
  while (total < (DWORD)size.QuadPart &&
         ReadFile(h, out + total, (DWORD)size.QuadPart - total, &got, NULL) && got > 0) {
    total += got;
  }
  CloseHandle(h);
  if (total != (DWORD)size.QuadPart) nw_last_read_error = ERROR_READ_FAULT;
  return out;
}

int32_t nw_read_error(void) { return nw_last_read_error; }

// Writes <path>.tmp, then renames it over <path>. Returns a Win32 error.
int32_t nw_write_file_atomic(moonbit_string_t path, moonbit_bytes_t data) {
  WCHAR *p = mbt_to_wide(path);
  if (!p) return ERROR_OUTOFMEMORY;
  size_t n = wcslen(p);
  WCHAR *tmp = (WCHAR *)malloc((n + 5) * sizeof(WCHAR));
  if (!tmp) {
    free(p);
    return ERROR_OUTOFMEMORY;
  }
  memcpy(tmp, p, n * sizeof(WCHAR));
  memcpy(tmp + n, L".tmp", 5 * sizeof(WCHAR));
  DWORD err = 0;
  HANDLE h = CreateFileW(tmp, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  if (h == INVALID_HANDLE_VALUE) {
    err = GetLastError();
  } else {
    DWORD len = (DWORD)Moonbit_array_length(data), put = 0;
    if (!WriteFile(h, data, len, &put, NULL) || put != len) err = GetLastError();
    CloseHandle(h);
    if (!err && !MoveFileExW(tmp, p, MOVEFILE_REPLACE_EXISTING)) err = GetLastError();
    if (err) DeleteFileW(tmp);
  }
  free(tmp);
  free(p);
  return (int32_t)err;
}

// Ends a process (installer: tray or UI running from bin\ before it is
// replaced). Returns 1 when it was terminated or had already exited.
int32_t nw_terminate_process(int32_t pid) {
  HANDLE h = OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, (DWORD)pid);
  if (!h) return GetLastError() == ERROR_INVALID_PARAMETER ? 1 : 0;
  BOOL ok = TerminateProcess(h, 0);
  if (ok) WaitForSingleObject(h, 5000);
  CloseHandle(h);
  return ok ? 1 : 0;
}

int32_t nw_file_exists(moonbit_string_t path) {
  WCHAR *p = mbt_to_wide(path);
  if (!p) return 0;
  DWORD a = GetFileAttributesW(p);
  free(p);
  return a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_DIRECTORY);
}

// Creates a directory (one level). 0 when it exists afterwards, else a Win32 error.
int32_t nw_make_dir(moonbit_string_t path) {
  WCHAR *p = mbt_to_wide(path);
  if (!p) return ERROR_OUTOFMEMORY;
  DWORD err = CreateDirectoryW(p, NULL) ? 0 : GetLastError();
  free(p);
  return err == ERROR_ALREADY_EXISTS ? 0 : (int32_t)err;
}

// Overwrites a file in place (open, write, cut to length). For config.json,
// which the user may modify but not replace: the data directory itself
// only grants the user read, so no temporary file can be created there.
int32_t nw_write_file_in_place(moonbit_string_t path, moonbit_bytes_t data) {
  WCHAR *p = mbt_to_wide(path);
  if (!p) return ERROR_OUTOFMEMORY;
  HANDLE h = CreateFileW(p, GENERIC_WRITE, FILE_SHARE_READ, NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
  free(p);
  if (h == INVALID_HANDLE_VALUE) return (int32_t)GetLastError();
  DWORD err = 0, len = (DWORD)Moonbit_array_length(data), put = 0;
  if (!WriteFile(h, data, len, &put, NULL) || put != len) err = GetLastError();
  if (!err && !SetEndOfFile(h)) err = GetLastError();
  CloseHandle(h);
  return (int32_t)err;
}

// Creates (or replaces) a .lnk shortcut. Returns 0 or an HRESULT.
int32_t nw_create_shortcut(moonbit_string_t lnk, moonbit_string_t target, moonbit_string_t args,
                           moonbit_string_t icon, moonbit_string_t description) {
  WCHAR *l = mbt_to_wide(lnk), *t = mbt_to_wide(target), *a = mbt_to_wide(args);
  WCHAR *i = mbt_to_wide(icon), *d = mbt_to_wide(description);
  HRESULT hr = E_OUTOFMEMORY;
  if (l && t && a && i && d) {
    HRESULT init = CoInitializeEx(NULL, COINIT_APARTMENTTHREADED);
    IShellLinkW *sl = NULL;
    hr = CoCreateInstance(&CLSID_ShellLink, NULL, CLSCTX_INPROC_SERVER, &IID_IShellLinkW, (void **)&sl);
    if (SUCCEEDED(hr)) {
      sl->lpVtbl->SetPath(sl, t);
      sl->lpVtbl->SetArguments(sl, a);
      sl->lpVtbl->SetDescription(sl, d);
      if (i[0]) sl->lpVtbl->SetIconLocation(sl, i, 0);
      // Working directory: the target's folder.
      WCHAR dir[MAX_PATH];
      wcsncpy(dir, t, MAX_PATH - 1);
      dir[MAX_PATH - 1] = 0;
      WCHAR *slash = wcsrchr(dir, L'\\');
      if (slash) {
        *slash = 0;
        sl->lpVtbl->SetWorkingDirectory(sl, dir);
      }
      IPersistFile *pf = NULL;
      hr = sl->lpVtbl->QueryInterface(sl, &IID_IPersistFile, (void **)&pf);
      if (SUCCEEDED(hr)) {
        hr = pf->lpVtbl->Save(pf, l, TRUE);
        pf->lpVtbl->Release(pf);
      }
      sl->lpVtbl->Release(sl);
    }
    if (SUCCEEDED(init)) CoUninitialize();
  }
  free(l);
  free(t);
  free(a);
  free(i);
  free(d);
  return SUCCEEDED(hr) ? 0 : (int32_t)hr;
}

// Deletes a file; a missing file is success. Returns 0 or a Win32 error.
int32_t nw_delete_file(moonbit_string_t path) {
  WCHAR *p = mbt_to_wide(path);
  if (!p) return ERROR_OUTOFMEMORY;
  DWORD err = DeleteFileW(p) ? 0 : GetLastError();
  free(p);
  return (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) ? 0 : (int32_t)err;
}

// Query only the launch options of a same-account supported core. Do not
// expose command lines (which can contain credentials) to the UI or disk.
typedef LONG (NTAPI *nw_query_process_t)(HANDLE, ULONG, PVOID, ULONG, PULONG);
typedef LONG (NTAPI *nw_query_file_t)(HANDLE, PVOID, PVOID, ULONG, ULONG);

moonbit_string_t nw_core_flags(int32_t pid) {
  HANDLE h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
  if (!h) return moonbit_make_string(0,0);
  WCHAR image[1024], self[256], other[256];
  DWORD len = 1024;
  WCHAR *args = NULL;
  int used = 0;
  if (!QueryFullProcessImageNameW(h, 0, image, &len) ||
      !token_info(h, NULL, other, 256) ||
      !token_info(GetCurrentProcess(), NULL, self, 256) ||
      wcscmp(self, other)) goto done;
  const WCHAR *name = wcsrchr(image, L'\\');
  if (!name) goto done;
  name++;
  const WCHAR *allowed[] = {L"sing-box.exe", L"xray.exe", L"v2ray.exe",
      L"mihomo.exe", L"mihomo-windows-amd64.exe", L"clash.exe", L"clash-meta.exe",
      L"verge-mihomo.exe", L"verge-mihomo-alpha.exe", L"flclashcore.exe", NULL};
  int i = 0;
  while (allowed[i] && _wcsicmp(allowed[i], name)) i++;
  if (!allowed[i]) goto done;
  nw_query_process_t query = (nw_query_process_t)GetProcAddress(
      GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess");
  // ProcessCommandLineInformation. Limited query access, no process memory reads.
  struct { USHORT length, cap; WCHAR *text; WCHAR data[32768]; } line = {0};
  ULONG n = 0;
  if (!query || query(h, 60, &line, sizeof(line), &n) < 0 ||
      !line.text || (uintptr_t)line.text < (uintptr_t)&line ||
      (uintptr_t)line.text > (uintptr_t)(&line+1) - line.length - 2) goto done;
  line.text[line.length/2] = 0;
  int count = 0;
  LPWSTR *argv = CommandLineToArgvW(line.text, &count);
  if (!argv) goto done;
  args = calloc(32768, sizeof(WCHAR));
  if (args) for (int j=1; j<count; j++) {
    const WCHAR *keys[] = {L"-c", L"--config", L"-config", L"-f",
        L"-D", L"--directory", L"-d", L"-C", L"--config-directory", L"-confdir", NULL};
    for (int k=0; keys[k]; k++) {
      size_t size = wcslen(keys[k]);
      if (wcsncmp(argv[j],keys[k],size)) continue;
      const WCHAR *v = NULL;
      if (argv[j][size] == L'=') v = argv[j]+size+1;
      else if (!argv[j][size] && j+1<count) v = argv[++j];
      if (!v) continue;
      if (!*v || wcspbrk(v,L"\r\n") || used+size+wcslen(v)+2 >= 32768) {
        used = 0; j = count; break;
      }
      if (used) args[used++] = L'\n';
      memcpy(args+used,keys[k],size*2); used += (int)size;
      args[used++] = L'=';
      size = wcslen(v);
      memcpy(args+used,v,size*2); used += (int)size;
      break;
    }
  }
  LocalFree(argv);
done:
  CloseHandle(h);
  moonbit_string_t result = used ? wide_to_mbt(args,used) : moonbit_make_string(0,0);
  free(args);
  return result;
}

// No discovery through UNC, devices, alternate streams, or junctions.
static int nw_local_path(WCHAR *p) {
  if (!p || wcslen(p)<4 || p[1]!=L':' || p[2]!=L'\\' ||
      wcspbrk(p+2,L":/*?\"<>|") || wcsstr(p,L"\\..\\") || wcsstr(p,L"\\.\\"))
    return 0;
  WCHAR drive[]={p[0],L':',L'\\',0};
  if (GetDriveTypeW(drive)!=DRIVE_FIXED) return 0;
  for (WCHAR *q=p+3;;q++) {
    if (*q && *q!=L'\\') continue;
    WCHAR saved=*q;
    *q = 0;
    DWORD attrs=GetFileAttributesW(p);
    *q=saved;
    if (attrs==INVALID_FILE_ATTRIBUTES || (attrs & FILE_ATTRIBUTE_REPARSE_POINT)) return 0;
    if (!saved) return !(attrs & FILE_ATTRIBUTE_DIRECTORY);
  }
}

// The process must actually have this file open. An old or unrelated
// file of the same name is not evidence. Unsupported filesystems fail closed.
static int nw_file_used_by(HANDLE h, DWORD pid) {
  nw_query_file_t query = (nw_query_file_t)GetProcAddress(
      GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationFile");
  ULONG_PTR io[2]={0};
  struct { ULONG count; ULONG_PTR ids[128]; } owners = {0};
  if (!query || query(h,io,&owners,sizeof(owners),47)<0 || owners.count>128) return 0;
  for (ULONG i=0;i<owners.count;i++) if (owners.ids[i]==pid) return 1;
  return 0;
}

// Read a bounded JSON launch config. Return its last-write time from the
// same handle. Never use a modified Xray config as proof of a live mapping.
moonbit_bytes_t nw_core_document(moonbit_string_t path, int64_t *stamp, int32_t read_text) {
  WCHAR *p = mbt_to_wide(path);
  HANDLE h = nw_local_path(p) ? CreateFileW(p, GENERIC_READ,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING,
      FILE_FLAG_OPEN_REPARSE_POINT, NULL) : INVALID_HANDLE_VALUE;
  free(p);
  if (h==INVALID_HANDLE_VALUE) return moonbit_make_bytes(0,0);
  BY_HANDLE_FILE_INFORMATION info;
  moonbit_bytes_t out = NULL;
  if (GetFileType(h)==FILE_TYPE_DISK && GetFileInformationByHandle(h,&info) &&
      !(info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) &&
      !info.nFileSizeHigh && info.nFileSizeLow && info.nFileSizeLow<=8388608) {
    *stamp = ((int64_t)info.ftLastWriteTime.dwHighDateTime << 32) | info.ftLastWriteTime.dwLowDateTime;
    if (*stamp > 0 && read_text) {
      DWORD got=0;
      out = moonbit_make_bytes(info.nFileSizeLow,0);
      if (!ReadFile(h,out,info.nFileSizeLow,&got,NULL) || got!=info.nFileSizeLow) *stamp=0;
    }
  }
  CloseHandle(h);
  return out ? out : moonbit_make_bytes(0,0);
}

// One bounded read from a log. State lives in the
// MoonBit tail object, so independent collectors never share a cursor.
// state: offset, file id, volume, rotated, error, birth time, owner PID, process start.
moonbit_bytes_t nw_tail_chunk(moonbit_string_t path, int64_t *state) {
  WCHAR *p = mbt_to_wide(path);
  DWORD owner = (DWORD)state[6];
  int allowed = p && (!owner || nw_local_path(p));
  HANDLE h = allowed ? CreateFileW(p, GENERIC_READ,
      FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL,
      OPEN_EXISTING, owner ? FILE_FLAG_OPEN_REPARSE_POINT : FILE_ATTRIBUTE_NORMAL, NULL) : INVALID_HANDLE_VALUE;
  DWORD err = allowed ? GetLastError() : ERROR_ACCESS_DENIED;
  free(p);
  state[3] = state[4] = 0;
  if (h == INVALID_HANDLE_VALUE) {
    state[4] = err;
    return moonbit_make_bytes(0, 0);
  }
  BY_HANDLE_FILE_INFORMATION info;
  if (GetFileType(h) != FILE_TYPE_DISK ||
      !GetFileInformationByHandle(h, &info) ||
      (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) {
    state[4] = ERROR_INVALID_DATA;
    CloseHandle(h);
    return moonbit_make_bytes(0, 0);
  }
  int64_t id = (int64_t)(((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow);
  int64_t birth = ((int64_t)info.ftCreationTime.dwHighDateTime << 32) | info.ftCreationTime.dwLowDateTime;
  int64_t size = ((int64_t)info.nFileSizeHigh << 32) | info.nFileSizeLow;
  if (owner) {
    // Asking Windows for every open PID is costly. Cache idle status only.
    // No bytes are returned on this path; every append is verified afresh.
    int64_t now = (int64_t)GetTickCount64();
    if (state[8] && now - state[8] < 10000 && size == state[9] &&
        (state[10] || (size == state[0] && id == state[1] &&
          state[2] == info.dwVolumeSerialNumber && state[5] == birth))) {
      state[4] = state[10];
      CloseHandle(h);
      return moonbit_make_bytes(0,0);
    }
    state[8] = now;
    state[9] = size;
    state[10] = 0;
    if (nw_process_create_time((int32_t)owner) != state[7] ||
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) || !nw_file_used_by(h,owner)) {
      state[4] = state[10] = ERROR_NOT_READY;
      CloseHandle(h);
      return moonbit_make_bytes(0,0);
    }
  }
  if (state[0] == -2) state[0] = size > 262144 ? size - 262144 : 0;
  else if (state[0] < 0) state[0] = size; // ignore history on explicit attach
  else if (id != state[1] || state[2] != info.dwVolumeSerialNumber ||
           state[5] != birth || size < state[0]) {
    state[0] = 0;
    state[3] = 1;
  }
  state[1] = id;
  state[2] = info.dwVolumeSerialNumber;
  state[5] = birth;
  LARGE_INTEGER start;
  start.QuadPart = state[0];
  DWORD n = (DWORD)((size - state[0]) > 262144 ? 262144 : size - state[0]);
  moonbit_bytes_t out = moonbit_make_bytes((int32_t)n, 0);
  DWORD got = 0;
  if (n && (!SetFilePointerEx(h, start, NULL, FILE_BEGIN) ||
            !ReadFile(h, out, n, &got, NULL) || got != n)) {
    state[4] = ERROR_READ_FAULT;
  } else {
    state[0] += got;
  }
  CloseHandle(h);
  return out;
}
