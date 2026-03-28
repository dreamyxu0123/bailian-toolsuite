#include "iostream"
#include <Windows.h>
#include <algorithm>
#include <chrono>
#include <cstdarg>
#include <cstdint>
#include <cstring>
#include <ctime>
#include <cwchar>
#include <fstream>
#include <iostream>
#include <processsnapshot.h>
#include <psapi.h>
#include <string>
#include <thread>
#include <tlhelp32.h>
#include <vector>

#define _SILENCE_EXPERIMENTAL_FILESYSTEM_DEPRECATION_WARNING

#include <experimental/filesystem>

// 获取同名进程的所有PID，并返回内存占用最大的那个PID
DWORD GetMaxMemoryPidByName(const WCHAR *name,
                            std::vector<DWORD> *outPids = nullptr) {
  if (outPids)
    outPids->clear();

  HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
  if (snapshot == INVALID_HANDLE_VALUE)
    return 0;

  PROCESSENTRY32W pe32 = {};
  pe32.dwSize = sizeof(PROCESSENTRY32W);

  DWORD firstPid = 0;
  DWORD maxPid = 0;
  SIZE_T maxMem = 0;

  if (Process32FirstW(snapshot, &pe32)) {
    do {
      if (_wcsicmp(pe32.szExeFile, name) == 0) {
        DWORD pid = pe32.th32ProcessID;
        if (!firstPid)
          firstPid = pid;
        if (outPids)
          outPids->push_back(pid);

        HANDLE hProcess =
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hProcess)
          hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!hProcess)
          continue;

        PROCESS_MEMORY_COUNTERS_EX pmc = {};
        pmc.cb = sizeof(pmc);

        SIZE_T mem = 0;
        if (GetProcessMemoryInfo(hProcess, (PROCESS_MEMORY_COUNTERS *)&pmc,
                                 sizeof(pmc))) {
          mem = pmc.PrivateUsage ? pmc.PrivateUsage : pmc.WorkingSetSize;
        }
        CloseHandle(hProcess);

        if (mem > maxMem) {
          maxMem = mem;
          maxPid = pid;
        }
      }
    } while (Process32NextW(snapshot, &pe32));
  }

  CloseHandle(snapshot);
  return maxPid ? maxPid : firstPid;
}

struct ModuleInfo {
  uintptr_t base = 0;
  std::wstring name;
};

// CE 分组语法通用扫描：
// values 以 DWORD 为单位连续匹配，匹配到后把匹配起点处 values[0] 写成 newValue
static void BuildPatternBytesFromDWORDs(const std::vector<DWORD> &values,
                                        std::vector<uint8_t> &outPatternBytes) {
  outPatternBytes.resize(values.size() * sizeof(DWORD));
  memcpy(outPatternBytes.data(), values.data(), outPatternBytes.size());
}

static void UpdateTail(std::vector<uint8_t> &tail,
                       const std::vector<uint8_t> &search, SIZE_T tailKeep) {
  if (tailKeep == 0) {
    tail.clear();
    return;
  }
  if (search.size() > tailKeep) {
    tail.assign(search.end() - tailKeep, search.end());
  } else {
    tail = search;
  }
}

static size_t
ScanSearchAndWriteFirstValue(HANDLE hProcess, uintptr_t regionBase,
                             SIZE_T regionSize, const uint8_t *patternBytes,
                             SIZE_T patternSizeBytes,
                             const std::vector<uint8_t> &search,
                             uintptr_t searchStartAddr, DWORD newValue) {
  if (search.size() < patternSizeBytes)
    return 0;

  size_t matches = 0;
  const SIZE_T maxI = search.size() - patternSizeBytes;

  for (SIZE_T i = 0; i <= maxI; ++i) {
    if (memcmp(search.data() + i, patternBytes, patternSizeBytes) != 0)
      continue;

    uintptr_t matchAddr = searchStartAddr + i;
    uintptr_t writeAddr = matchAddr;

    if (writeAddr >= regionBase &&
        (writeAddr + sizeof(DWORD)) <= (regionBase + regionSize)) {
      SIZE_T written = 0;
      if (WriteProcessMemory(hProcess, reinterpret_cast<LPVOID>(writeAddr),
                             &newValue, sizeof(DWORD), &written) &&
          written == sizeof(DWORD)) {
        matches++;
      }
    }
  }

  return matches;
}

static size_t
ScanRegionGroupedAndReplaceFirst(HANDLE hProcess, uintptr_t regionBase,
                                 SIZE_T regionSize, const uint8_t *patternBytes,
                                 SIZE_T patternSizeBytes, DWORD newValue,
                                 SIZE_T chunkSize, SIZE_T tailKeep) {
  size_t matches = 0;

  SIZE_T offset = 0;
  std::vector<uint8_t> tail;

  while (offset < regionSize) {
    SIZE_T remaining = regionSize - offset;
    SIZE_T toRead = (chunkSize < remaining) ? chunkSize : remaining;
    std::vector<uint8_t> buf(toRead);
    SIZE_T bytesRead = 0;

    if (!ReadProcessMemory(hProcess,
                           reinterpret_cast<LPCVOID>(regionBase + offset),
                           buf.data(), toRead, &bytesRead) ||
        bytesRead < sizeof(DWORD)) {
      offset += toRead;
      continue;
    }

    // search = tail(上一块末尾) + buf(当前块)
    std::vector<uint8_t> search;
    if (!tail.empty()) {
      search.reserve(tail.size() + bytesRead);
      search.insert(search.end(), tail.begin(), tail.end());
    }
    search.insert(search.end(), buf.begin(), buf.begin() + bytesRead);

    uintptr_t searchStartAddr = (regionBase + offset) - tail.size();
    matches += ScanSearchAndWriteFirstValue(hProcess, regionBase, regionSize,
                                            patternBytes, patternSizeBytes,
                                            search, searchStartAddr, newValue);

    // 更新 tail（保证跨 chunk 的完整匹配仍可命中）
    UpdateTail(tail, search, tailKeep);

    offset += toRead;
  }

  return matches;
}

static size_t ScanGroupedAndZeroIndex(DWORD pid,
                                      const std::vector<DWORD> &values,
                                      DWORD newValue) {
  if (values.empty())
    return 0;

  HANDLE hProcess = OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ |
                                    PROCESS_VM_WRITE | PROCESS_VM_OPERATION,
                                FALSE, pid);
  if (!hProcess)
    return 0;

  std::vector<uint8_t> patternBytes;
  BuildPatternBytesFromDWORDs(values, patternBytes);
  const SIZE_T patternSizeBytes = patternBytes.size();

  const SIZE_T chunkSize = 0x10000;
  const SIZE_T tailKeep =
      (patternSizeBytes > sizeof(DWORD)) ? (patternSizeBytes - 1) : 0;

  MEMORY_BASIC_INFORMATION mbi = {};
  uintptr_t addr = 0;
  size_t matches = 0;

  while (VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(addr), &mbi,
                        sizeof(mbi)) == sizeof(mbi)) {
    if (mbi.State == MEM_COMMIT &&
        !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
      const DWORD readableMask = PAGE_READONLY | PAGE_READWRITE |
                                 PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE |
                                 PAGE_WRITECOPY;
      if (mbi.Protect & readableMask) {
        uintptr_t regionBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
        SIZE_T regionSize = mbi.RegionSize;

        matches += ScanRegionGroupedAndReplaceFirst(
            hProcess, regionBase, regionSize, patternBytes.data(),
            patternSizeBytes, newValue, chunkSize, tailKeep);
      }
    }

    addr += mbi.RegionSize;
  }

  CloseHandle(hProcess);
  return matches;
}

static size_t ScanGroupedAndZeroFirst(DWORD pid, DWORD v0, DWORD v1) {
  std::vector<DWORD> fields = {v0, v1};
  return ScanGroupedAndZeroIndex(pid, fields, 0);
}

size_t modify_value(DWORD pid, const std::string &label,
                    const std::vector<DWORD> &fields) {
  size_t matches = ScanGroupedAndZeroIndex(pid, fields, 0);
  if (matches > 0) {
    std::cout << label << " " << fields[0] << "s 修改为0成功: " << matches
              << std::endl;
  }
  return matches;
}

int main(int argc, char *argv[]) {
  // 让控制台按 UTF-8 显示中文
  SetConsoleOutputCP(CP_UTF8);
  SetConsoleCP(CP_UTF8);

  constexpr SIZE_T kMinMemBytes = 300ULL * 1024 * 1024;

  auto GetPidsMemAbove = [&](const std::wstring &exeName,
                             SIZE_T minBytes) -> std::vector<DWORD> {
    std::vector<DWORD> out;

    HANDLE snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snapshot == INVALID_HANDLE_VALUE)
      return out;

    PROCESSENTRY32W pe32 = {};
    pe32.dwSize = sizeof(PROCESSENTRY32W);

    if (Process32FirstW(snapshot, &pe32)) {
      do {
        if (_wcsicmp(pe32.szExeFile, exeName.c_str()) != 0)
          continue;

        DWORD pid = pe32.th32ProcessID;
        HANDLE hProcess =
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid);
        if (!hProcess)
          hProcess = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, pid);
        if (!hProcess)
          continue;

        PROCESS_MEMORY_COUNTERS_EX pmc = {};
        pmc.cb = sizeof(pmc);

        SIZE_T mem = 0;
        if (GetProcessMemoryInfo(hProcess, (PROCESS_MEMORY_COUNTERS *)&pmc,
                                 sizeof(pmc))) {
          mem = pmc.PrivateUsage ? pmc.PrivateUsage : pmc.WorkingSetSize;
        }

        CloseHandle(hProcess);

        if (mem > minBytes)
          out.push_back(pid);
      } while (Process32NextW(snapshot, &pe32));
    }

    CloseHandle(snapshot);
    return out;
  };

  std::wstring processName = L"WeChatAppEx.exe";
  std::vector<DWORD> pids = GetPidsMemAbove(processName, kMinMemBytes);

  std::cout << "WeChatAppEx.exe 内存>" << (kMinMemBytes / (1024 * 1024))
            << "MB 的 pid 个数: " << pids.size() << std::endl;

  for (DWORD pid : pids) {
    std::cout << "处理 pid = " << std::dec << pid << " (0x" << std::hex << pid
              << std::dec << ")" << std::endl;

    std::vector<DWORD> fields;
    size_t matches;

    fields = {120, 5632};
    matches = modify_value(pid, "小怪CD 120s 修改为0成功", fields);
    if (matches == 0)
      continue;

    fields = {600, 5632};
    matches = modify_value(pid, "BOSS1 CD 600s 修改为0成功", fields);
    if (matches == 0)
      continue;

    fields = {1200, 5632};
    matches = modify_value(pid, "BOSS2 CD 1200s 修改为0成功", fields);

    fields = {120000, 0, 0, 0};
    matches = modify_value(pid, "技能CD 120000s 修改为0成功", fields);

    fields = {200000, 0, 0};
    matches = modify_value(pid, "减伤 200000 修改为0成功", fields);
  }

  return 0;
}
