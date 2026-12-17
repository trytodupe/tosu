#ifdef __unix__
#include <dirent.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <sys/uio.h>
#include <unistd.h>
#include <algorithm>
#include <cerrno>
#include <charconv>
#include <climits>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>
#include "../logger.h"
#include "memory.h"

namespace {

// Exception-free POSIX file read for /proc entries.
// tsprocess is compiled with -fno-exceptions, whereas libstdc++'s std::ifstream
// throws std::ios_base::failure when a short-lived process exits mid-read.
std::string read_file(const std::string &path) {
  const int fd = ::open(path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return "";
  }

  std::string content;
  char buf[4096];
  for (;;) {
    const ssize_t n = ::read(fd, buf, sizeof(buf));
    if (n > 0) {
      content.append(buf, static_cast<std::size_t>(n));
    } else if (n == 0) {
      break;
    } else if (errno == EINTR) {
      continue;
    } else {
      content.clear();
      break;
    }
  }

  ::close(fd);
  return content;
}

template <typename T>
bool parse_int(std::string_view sv, T &out, int base = 10) {
  if (sv.empty()) {
    return false;
  }
  const auto *begin = sv.data();
  const auto *end = begin + sv.size();
  const auto [ptr, ec] = std::from_chars(begin, end, out, base);
  return ec == std::errc{} && ptr == end;
}

}  // namespace

std::vector<uint32_t> memory::find_processes(const std::vector<std::string> &process_names) {
  std::vector<uint32_t> process_ids;
  const auto dir = opendir("/proc");
  if (dir) {
    dirent *entry;
    while ((entry = readdir(dir)) != nullptr) {
      if (entry->d_type == DT_DIR) {
        std::string pid_str(entry->d_name);
        uint32_t pid = 0;
        if (!parse_int(pid_str, pid, 10)) {
          continue;
        }
        const auto cmdline_path = "/proc/" + pid_str + "/comm";
        const auto cmdline = read_file(cmdline_path);
        if (cmdline.empty()) {
          continue;
        }
        // Check if the process name matches any in the provided list
        for (const auto &process_name : process_names) {
          if (cmdline.find(process_name) != std::string::npos) {
            process_ids.push_back(pid);
          }
        }
      }
    }
    closedir(dir);
  }
  return process_ids;
}

void *memory::open_process(uint32_t id) {
  return reinterpret_cast<void *>(id);
}

void memory::close_handle(void *handle) {
  // do nothing
}

bool memory::is_process_exist(void *process) {
  const auto pid = reinterpret_cast<uintptr_t>(process);
  struct stat sts;
  const auto proc_path = "/proc/" + std::to_string(pid);
  if (stat(proc_path.c_str(), &sts) == -1 && errno == ENOENT) {
    return false;
  }
  return true;
}

// Returns the process creation time as unix epoch milliseconds, or 0 on failure.
// /proc/<pid> is created when the process starts, so its ctime approximates it.
uint64_t memory::get_process_start_time(void *process) {
  const auto pid = reinterpret_cast<uintptr_t>(process);
  struct stat sts;
  const auto proc_path = "/proc/" + std::to_string(pid);
  if (stat(proc_path.c_str(), &sts) != 0) {
    return 0;
  }
  return static_cast<uint64_t>(sts.st_ctime) * 1000ULL;
}

bool memory::is_process_64bit(uint32_t id) {
  const auto exe_path = "/proc/" + std::to_string(id) + "/exe";
  const int fd = ::open(exe_path.c_str(), O_RDONLY | O_CLOEXEC);
  if (fd < 0) {
    return false;
  }

  unsigned char header[5];
  std::size_t total = 0;
  while (total < sizeof(header)) {
    const ssize_t n = ::read(fd, header + total, sizeof(header) - total);
    if (n > 0) {
      total += static_cast<std::size_t>(n);
    } else if (n < 0 && errno == EINTR) {
      continue;
    } else {
      break;
    }
  }
  ::close(fd);

  if (total < sizeof(header)) {
    return false;
  }
  if (header[0] != 0x7F || header[1] != 'E' || header[2] != 'L' || header[3] != 'F') {
    return false;
  }

  return header[4] == 2;
}

std::string memory::get_process_path(void *process) {
  const auto pid = reinterpret_cast<uintptr_t>(process);
  const auto path = "/proc/" + std::to_string(pid) + "/exe";
  char buf[PATH_MAX];
  const auto len = readlink(path.c_str(), buf, sizeof(buf) - 1);
  if (len != -1) {
    buf[len] = '\0';
    return std::string(buf);
  }
  return "";
}

std::string memory::get_process_command_line(void *process) {
  const auto pid = reinterpret_cast<uintptr_t>(process);
  auto cmdline = read_file("/proc/" + std::to_string(pid) + "/cmdline");

  if (cmdline.empty()) {
    return "";
  }

  std::replace(cmdline.begin(), cmdline.end(), '\0', ' ');

  if (!cmdline.empty() && cmdline.back() == ' ') {
    cmdline.pop_back();
  }

  return cmdline;
}

std::string memory::get_process_cwd(void *process) {
  const auto pid = reinterpret_cast<uintptr_t>(process);
  const auto path = "/proc/" + std::to_string(pid) + "/cwd";
  char buf[PATH_MAX];
  const auto len = readlink(path.c_str(), buf, sizeof(buf) - 1);
  if (len != -1) {
    buf[len] = '\0';
    return std::string(buf);
  }
  return "";
}

bool memory::read_buffer(void *process, uintptr_t address, std::size_t size, uint8_t *buffer) {
  const auto pid = reinterpret_cast<uintptr_t>(process);

  iovec local_iov{buffer, size};
  iovec remote_iov{reinterpret_cast<void *>(address), size};

  const auto result_size = process_vm_readv(pid, &local_iov, 1, &remote_iov, 1, 0);

  const auto success = result_size == size;

  if (!success && errno == EPERM) {
    logger::println("failed to read address {:x} of size {:x}", address, size);
    logger::println("Consider running with sudo or using setcap:");
    logger::println("  sudo /path/to/tosu");
    logger::println("  sudo setcap cap_sys_ptrace=eip /path/to/tosu");
  }

  return success;
}

std::vector<MemoryRegion> memory::query_regions(void *process) {
  std::vector<MemoryRegion> regions;

  const auto pid = reinterpret_cast<uintptr_t>(process);
  const auto maps_content = read_file("/proc/" + std::to_string(pid) + "/maps");
  if (maps_content.empty()) {
    return regions;
  }

  std::string_view remaining(maps_content);
  while (!remaining.empty()) {
    const auto nl = remaining.find('\n');
    const auto line = nl == std::string_view::npos ? remaining : remaining.substr(0, nl);
    remaining = nl == std::string_view::npos ? std::string_view{} : remaining.substr(nl + 1);

    const auto first_space = line.find(' ');
    if (first_space == std::string_view::npos || first_space + 5 > line.size()) {
      continue;
    }

    const auto address_range = line.substr(0, first_space);
    const auto dash = address_range.find('-');
    if (dash == std::string_view::npos) {
      continue;
    }

    uint64_t start_addr = 0;
    uint64_t end_addr = 0;
    if (!parse_int(address_range.substr(0, dash), start_addr, 16) ||
        !parse_int(address_range.substr(dash + 1), end_addr, 16) ||
        end_addr < start_addr) {
      continue;
    }

    const auto protections = line.substr(first_space + 1, 4);
    if (protections[0] == 'r' && protections[1] == 'w') {
      MemoryRegion region;
      region.address = start_addr;
      region.size = end_addr - start_addr;
      regions.push_back(region);
    }
  }

  return regions;
}

void *memory::get_foreground_window_process() {
  return 0;
}

#endif
