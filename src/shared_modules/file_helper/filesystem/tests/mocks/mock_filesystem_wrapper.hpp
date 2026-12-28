#pragma once

#include <gmock/gmock.h>
#include <optional>

#include <ifilesystem_wrapper.hpp>

class MockFileSystemWrapper : public IFileSystemWrapper
{
    public:
        MOCK_METHOD(bool, exists, (const std::filesystem::path& path), (const, override));
        MOCK_METHOD(bool, is_directory, (const std::filesystem::path& path), (const, override));
        MOCK_METHOD(bool, is_regular_file, (const std::filesystem::path& path), (const, override));
        MOCK_METHOD(bool, is_socket, (const std::filesystem::path& path), (const, override));
        MOCK_METHOD(bool, is_symlink, (const std::filesystem::path& path), (const, override));
        MOCK_METHOD(bool, is_absolute, (const std::filesystem::path& path), (const, override));
        MOCK_METHOD(std::filesystem::path, canonical, (const std::filesystem::path& path), (const, override));
        MOCK_METHOD(std::uintmax_t, remove_all, (const std::filesystem::path& path), (const, override));
        MOCK_METHOD(std::filesystem::path, temp_directory_path, (), (const, override));
        MOCK_METHOD(bool, create_directories, (const std::filesystem::path& path), (const, override));
        MOCK_METHOD(std::vector<std::filesystem::path>,
                    list_directory,
                    (const std::filesystem::path& path),
                    (const, override));
        MOCK_METHOD(void, rename, (const std::filesystem::path& from, const std::filesystem::path& to), (const, override));
        MOCK_METHOD(bool, remove, (const std::filesystem::path& path), (const, override));
        MOCK_METHOD(int, open, (const char* path, int flags, int mode), (const, override));
        MOCK_METHOD(int, flock, (int fd, int operation), (const, override));
        MOCK_METHOD(int, close, (int fd), (const, override));
        MOCK_METHOD(std::uintmax_t, file_size, (const std::filesystem::path& path), (const, override));
        MOCK_METHOD((std::optional<std::uintmax_t>),
                    directory_size,
                    (const std::filesystem::path& path, std::uintmax_t maxEntries, std::chrono::milliseconds deadline),
                    (const, override));
        MOCK_METHOD(std::optional<int64_t>, last_write_time, (const std::filesystem::path& path), (const, override));
};
