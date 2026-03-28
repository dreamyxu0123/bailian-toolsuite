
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
#include <set>
#include <string>
#include <thread>
#include <tlhelp32.h>
#include <vector>

#define _SILENCE_EXPERIMENTAL_FILESYSTEM_DEPRECATION_WARNING

#include <experimental/filesystem>

// CE 分组扫描：命中后从匹配起点打印 valueCount 个 DWORD（addr[0]..）

static void EnableDebugPrivilege() {
  HANDLE tok = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(),
                        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &tok))
    return;
  LUID luid{};
  if (!LookupPrivilegeValueW(nullptr, L"SeDebugPrivilege", &luid)) {
    CloseHandle(tok);
    return;
  }
  TOKEN_PRIVILEGES tp{};
  tp.PrivilegeCount = 1;
  tp.Privileges[0].Luid = luid;
  tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
  AdjustTokenPrivileges(tok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
  CloseHandle(tok);
}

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

static size_t ScanSearchAndPrintMatches(
    HANDLE hProcess, uintptr_t regionBase, SIZE_T regionSize,
    const uint8_t *patternBytes, SIZE_T patternSizeBytes,
    const std::vector<uint8_t> &search, uintptr_t searchStartAddr,
    size_t valueCount, std::set<std::vector<DWORD>> *seenValues) {
  if (search.size() < patternSizeBytes || valueCount == 0)
    return 0;

  size_t matches = 0;
  const SIZE_T maxI = search.size() - patternSizeBytes;
  const SIZE_T needBytes = valueCount * sizeof(DWORD);

  for (SIZE_T i = 0; i <= maxI; ++i) {
    if (memcmp(search.data() + i, patternBytes, patternSizeBytes) != 0)
      continue;

    uintptr_t matchAddr = searchStartAddr + i;
    if (matchAddr < regionBase ||
        matchAddr + needBytes > regionBase + regionSize)
      continue;

    std::vector<DWORD> v(valueCount);
    SIZE_T br = 0;
    if (!ReadProcessMemory(hProcess, reinterpret_cast<LPCVOID>(matchAddr),
                           v.data(), needBytes, &br) ||
        br != needBytes)
      continue;

    // 仅保留第二位 DWORD < 20000 的群组
    if (valueCount < 2 || v[1] >= 20000) {

      continue;
    }

    if (valueCount < 2 || v[2] > 0 || v[3] > 0) {

      continue;
    }

    if (seenValues && !seenValues->insert(v).second)
      continue;

    std::cout << std::hex << std::dec << " {";
    for (size_t k = 0; k < valueCount; ++k) {
      if (k)
        std::cout << ",";
      std::cout << v[k];
    }
    std::cout << "}\n";
    matches++;
  }

  return matches;
}

static size_t
ScanRegionGroupedAndPrint(HANDLE hProcess, uintptr_t regionBase,
                          SIZE_T regionSize, const uint8_t *patternBytes,
                          SIZE_T patternSizeBytes, SIZE_T chunkSize,
                          SIZE_T tailKeep, size_t valueCount,
                          std::set<std::vector<DWORD>> *seenValues) {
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

    std::vector<uint8_t> search;
    if (!tail.empty()) {
      search.reserve(tail.size() + bytesRead);
      search.insert(search.end(), tail.begin(), tail.end());
    }
    search.insert(search.end(), buf.begin(), buf.begin() + bytesRead);

    uintptr_t searchStartAddr = (regionBase + offset) - tail.size();
    matches += ScanSearchAndPrintMatches(
        hProcess, regionBase, regionSize, patternBytes, patternSizeBytes,
        search, searchStartAddr, valueCount, seenValues);

    UpdateTail(tail, search, tailKeep);

    offset += toRead;
  }

  return matches;
}

static size_t ScanGroupedAndPrint(DWORD pid, const std::vector<DWORD> &values,
                                  size_t valueCount) {
  if (values.empty() || valueCount == 0)
    return 0;

  EnableDebugPrivilege();
  HANDLE hProcess =
      OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid);
  if (!hProcess)
    return 0;

  std::vector<uint8_t> patternBytes;
  BuildPatternBytesFromDWORDs(values, patternBytes);
  const SIZE_T patternSizeBytes = patternBytes.size();

  const SIZE_T chunkSize = 0x10000;
  // 单 DWORD 也要 tailKeep = patternSizeBytes-1，否则跨 chunk 边界匹配丢失
  const SIZE_T tailKeep = patternSizeBytes > 1 ? (patternSizeBytes - 1) : 0;

  MEMORY_BASIC_INFORMATION mbi = {};
  uintptr_t addr = 0;
  size_t matches = 0;
  std::set<std::vector<DWORD>> seenValues;

  while (VirtualQueryEx(hProcess, reinterpret_cast<LPCVOID>(addr), &mbi,
                        sizeof(mbi)) == sizeof(mbi)) {
    if (mbi.State == MEM_COMMIT &&
        !(mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS))) {
      uintptr_t regionBase = reinterpret_cast<uintptr_t>(mbi.BaseAddress);
      SIZE_T regionSize = mbi.RegionSize;

      matches += ScanRegionGroupedAndPrint(
          hProcess, regionBase, regionSize, patternBytes.data(),
          patternSizeBytes, chunkSize, tailKeep, valueCount, &seenValues);
    }

    addr += mbi.RegionSize;
  }

  CloseHandle(hProcess);
  return matches;
}

int main(int argc, char *argv[]) {
  std::vector<DWORD> fields;
  size_t matches;
  fields = {20000};
  DWORD pid = 0;
  // 从命令行获取pid
  if (argc > 1) {
    pid = atoi(argv[1]);
  }
  matches = ScanGroupedAndPrint(pid, fields, 4);
  return 0;
}