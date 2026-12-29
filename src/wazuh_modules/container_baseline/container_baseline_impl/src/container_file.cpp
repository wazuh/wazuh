#include "container_file.hpp"

#include <dirent.h>
#include <fcntl.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <algorithm>
#include <cerrno>
#include <functional>

// Missing from the headers of the oldest package builders.
#ifndef O_PATH
#define O_PATH 010000000
#endif

namespace wazuh::container_baseline {

namespace {

// Declared here because the headers of the package builders predate openat2(2).
constexpr long          kOpenat2Syscall  = 437;
constexpr std::uint64_t kResolveInRoot   = 0x10;
constexpr int           kResolveAttempts = 8;

struct OpenHow
{
    std::uint64_t flags;
    std::uint64_t mode;
    std::uint64_t resolve;
};

int OpenInRoot(int rootFd, const char* path)
{
    OpenHow how {};
    how.flags   = O_PATH | O_CLOEXEC;
    how.resolve = kResolveInRoot;
    return static_cast<int>(::syscall(kOpenat2Syscall, rootFd, path, &how, sizeof(how)));
}

// Decided once, on a path no container controls, so a container cannot make
// one lookup fall back to the unconfined open. EPERM is a seccomp filter's.
bool HasOpenat2()
{
    static const bool supported = []()
    {
        const Utils::UniqueFD fd {OpenInRoot(AT_FDCWD, "/")};
        return fd.get() >= 0 || (errno != ENOSYS && errno != EPERM);
    }();
    return supported;
}

FileState StateOfErrno(int error)
{
    switch (error)
    {
        case ENOENT:
        case ENOTDIR:
        case ESRCH:
            return FileState::Absent;

        case ELOOP:
        case EXDEV:
        case ENAMETOOLONG:
            return FileState::Refused;

        default:
            return FileState::Error;
    }
}

// Opens the very inode that was checked, whatever its name refers to by now.
int Reopen(const ContainerPath& found, int flags)
{
    const std::string self = "/proc/self/fd/" + std::to_string(found.fd.get());
    return ::open(self.c_str(), flags | O_NONBLOCK | O_NOCTTY | O_CLOEXEC);
}

using Consumer = std::function<bool(const char* data, std::size_t size)>;

FileState ReadRegularFile(const ContainerPath& found, std::uint64_t maxBytes, const Consumer& consume)
{
    if (found.state != FileState::Ok)
    {
        return found.state;
    }

    if (!S_ISREG(found.st.st_mode) || static_cast<std::uint64_t>(found.st.st_size) > maxBytes)
    {
        return FileState::Refused;
    }

    if (found.st.st_size == 0)
    {
        return FileState::Ok;
    }

    const Utils::UniqueFD fd {Reopen(found, O_RDONLY)};

    if (fd.get() < 0)
    {
        return FileState::Error;
    }

    std::vector<char> buffer(64 * 1024);
    std::uint64_t     total = 0;

    while (true)
    {
        const ssize_t bytes = ::read(fd.get(), buffer.data(), buffer.size());

        if (bytes == 0)
        {
            return FileState::Ok;
        }

        if (bytes < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return FileState::Error;
        }

        total += static_cast<std::uint64_t>(bytes);

        if (total > maxBytes)
        {
            return FileState::Refused;
        }

        if (!consume(buffer.data(), static_cast<std::size_t>(bytes)))
        {
            return FileState::Error;
        }
    }
}

bool WriteAll(int fd, const char* data, std::size_t size)
{
    while (size > 0)
    {
        const ssize_t written = ::write(fd, data, size);

        if (written < 0)
        {
            if (errno == EINTR)
            {
                continue;
            }
            return false;
        }

        data += written;
        size -= static_cast<std::size_t>(written);
    }
    return true;
}

} // namespace

ContainerPath FindContainerPath(const std::string& rootfs, const std::string& path)
{
    ContainerPath found;
    int           fd = -1;

    if (HasOpenat2())
    {
        const Utils::UniqueFD root {::open(rootfs.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC)};

        if (root.get() < 0)
        {
            found.state = StateOfErrno(errno);
            return found;
        }

        // EAGAIN: a rename or mount raced with a ".." in the path.
        for (int attempt = 0; attempt < kResolveAttempts; ++attempt)
        {
            fd = OpenInRoot(root.get(), path.c_str());

            if (fd >= 0 || errno != EAGAIN)
            {
                break;
            }
        }
    }
    else
    {
        fd = ::open((rootfs + path).c_str(), O_PATH | O_CLOEXEC);
    }

    if (fd < 0)
    {
        found.state = StateOfErrno(errno);
        return found;
    }

    found.fd    = Utils::UniqueFD {fd};
    found.state = ::fstat(fd, &found.st) == 0 ? FileState::Ok : FileState::Error;
    return found;
}

FileState ReadContainerFile(const std::string& rootfs, const std::string& path, std::uint64_t maxBytes,
                            std::string& content)
{
    content.clear();

    const FileState state = ReadRegularFile(FindContainerPath(rootfs, path), maxBytes,
                                            [&content](const char* data, std::size_t size)
    {
        content.append(data, size);
        return true;
    });

    if (state != FileState::Ok)
    {
        content.clear();
    }
    return state;
}

FileState CopyContainerFile(const std::string& rootfs, const std::string& path, std::uint64_t maxBytes,
                            const std::string& destination, std::uint64_t& copied)
{
    copied = 0;

    const ContainerPath found = FindContainerPath(rootfs, path);

    if (found.state != FileState::Ok)
    {
        return found.state;
    }

    const Utils::UniqueFD out {::open(destination.c_str(), O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600)};

    if (out.get() < 0)
    {
        return FileState::Error;
    }

    return ReadRegularFile(found, maxBytes, [&](const char* data, std::size_t size)
    {
        copied += size;
        return WriteAll(out.get(), data, size);
    });
}

FileState ListContainerDirectory(const std::string& rootfs, const std::string& path, std::vector<std::string>& names)
{
    names.clear();

    const ContainerPath found = FindContainerPath(rootfs, path);

    if (found.state != FileState::Ok)
    {
        return found.state;
    }

    if (!S_ISDIR(found.st.st_mode))
    {
        return FileState::Refused;
    }

    const int fd = Reopen(found, O_RDONLY | O_DIRECTORY);

    if (fd < 0)
    {
        return FileState::Error;
    }

    DIR* dir = ::fdopendir(fd);

    if (dir == nullptr)
    {
        ::close(fd);
        return FileState::Error;
    }

    FileState state = FileState::Ok;

    while (true)
    {
        errno = 0;
        const dirent* entry = ::readdir(dir);

        if (entry == nullptr)
        {
            // ENOENT: the directory was removed while it was read.
            state = (errno == 0 || errno == ENOENT) ? FileState::Ok : FileState::Error;
            break;
        }

        const std::string name = entry->d_name;

        if (name == "." || name == "..")
        {
            continue;
        }

        if (names.size() == MAX_DIRECTORY_ENTRIES)
        {
            state = FileState::Refused;
            break;
        }
        names.push_back(name);
    }

    ::closedir(dir);

    if (state != FileState::Ok)
    {
        names.clear();
    }

    std::sort(names.begin(), names.end());
    return state;
}

} // namespace wazuh::container_baseline
