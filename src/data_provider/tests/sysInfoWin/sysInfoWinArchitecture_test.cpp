/*
 * Wazuh SysInfo
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it
 * and/or modify it under the terms of the GNU General Public
 * License (version 2) as published by the FSF - Free Software
 * Foundation.
 */

#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>
#include "gtest/gtest.h"
#include "packages/packageArchitectureWindows.h"
#include "sysInfoWin_test.h"

using namespace PackageArchitectureWindows;

namespace
{
    constexpr auto PRODUCT_CODE {"{90160000-008C-0000-1000-0000000FF1CE}"};

    /*
     * Stand-in for Probes: the files, the MSI platforms and the environment are the ones the test sets.
     */
    struct FakeProbes
    {
        static std::map<std::string, std::string> msiPlatforms;     // product code -> Template property
        static std::map<std::string, WORD> machines;                // path -> PE machine
        static std::map<std::string, std::string> mainExecutables;  // folder -> its main executable
        static std::map<std::string, std::string> environment;      // token -> value
        static std::set<std::string> nonLocalPaths;
        static std::set<std::string> anyCpu;    // paths whose PE reader has no machine to report
        static bool x86;
        static std::vector<std::string> msiQueries;
        static std::vector<std::string> peQueries;
        static bool throwOnMsi;
        static bool arm64;

        static void reset()
        {
            msiPlatforms.clear();
            machines.clear();
            mainExecutables.clear();
            environment.clear();
            nonLocalPaths.clear();
            anyCpu.clear();
            msiQueries.clear();
            peQueries.clear();
            x86 = true;
            throwOnMsi = false;
            arm64 = true;
        }

        static bool arm64Host()
        {
            return arm64;
        }

        static std::string msiPlatform(const std::string& productCode)
        {
            msiQueries.push_back(productCode);

            if (throwOnMsi)
            {
                throw std::runtime_error {"msi"};
            }

            const auto it {msiPlatforms.find(productCode)};
            return it == msiPlatforms.end() ? std::string {} :
                   it->second;
        }

        static std::optional<WORD> peMachine(const std::string& path)
        {
            peQueries.push_back(path);

            if (anyCpu.count(path))
            {
                return std::nullopt;
            }

            const auto it {machines.find(path)};
            return it == machines.end() ? std::nullopt : std::optional<WORD> {it->second};
        }

        static std::string mainExecutable(const std::string& directory)
        {
            const auto it {mainExecutables.find(directory)};
            return it == mainExecutables.end() ? std::string {} :
                   it->second;
        }

        static std::string expandEnvironment(const std::string& path)
        {
            auto expanded {path};

            for (const auto& [token, value] : environment)
            {
                const auto position {expanded.find(token)};

                if (position != std::string::npos)
                {
                    expanded.replace(position, token.size(), value);
                }
            }

            return expanded;
        }

        static bool x86Process()
        {
            return x86;
        }

        static bool isLocalFixedPath(const std::string& path)
        {
            return nonLocalPaths.find(path) == nonLocalPaths.end() && path.size() > 2 && path[1] == ':';
        }
    };

    std::map<std::string, std::string> FakeProbes::msiPlatforms;
    std::map<std::string, WORD> FakeProbes::machines;
    std::map<std::string, std::string> FakeProbes::mainExecutables;
    std::map<std::string, std::string> FakeProbes::environment;
    std::set<std::string> FakeProbes::nonLocalPaths;
    std::set<std::string> FakeProbes::anyCpu;
    bool FakeProbes::x86 {true};
    std::vector<std::string> FakeProbes::msiQueries;
    std::vector<std::string> FakeProbes::peQueries;
    bool FakeProbes::throwOnMsi {false};
    bool FakeProbes::arm64 {true};

    std::vector<unsigned char> peImage(const WORD machine, const size_t peOffset = 0x80, const size_t size = 0x200)
    {
        std::vector<unsigned char> bytes(size, 0);
        bytes[0] = 'M';
        bytes[1] = 'Z';
        bytes[0x3C] = static_cast<unsigned char>(peOffset & 0xFF);
        bytes[0x3D] = static_cast<unsigned char>((peOffset >> 8) & 0xFF);

        if (peOffset + 6 <= size)
        {
            bytes[peOffset] = 'P';
            bytes[peOffset + 1] = 'E';
            bytes[peOffset + 4] = static_cast<unsigned char>(machine & 0xFF);
            bytes[peOffset + 5] = static_cast<unsigned char>(machine >> 8);
        }

        return bytes;
    }

    constexpr size_t CLR_HEADER_FILE_OFFSET {0x200};

    // A PE32 image with a CLR header, laid out as a managed assembly: the CLR header is in the first section.
    std::vector<unsigned char> managedImage(const uint32_t clrFlags, const size_t size = 0x300)
    {
        constexpr size_t PE_OFFSET {0x80};
        constexpr size_t OPTIONAL_HEADER {PE_OFFSET + 24};
        auto bytes {peImage(PE_MACHINE_I386, PE_OFFSET, size)};
        const auto put32 = [&bytes](const size_t offset, const uint32_t value)
        {
            for (size_t i {0}; i < 4; ++i)
            {
                bytes[offset + i] = static_cast<unsigned char>((value >> (8 * i)) & 0xFF);
            }
        };
        bytes[PE_OFFSET + 6] = 1;                                       // One section.
        bytes[PE_OFFSET + 20] = 224;                                    // Size of the PE32 optional header.
        bytes[OPTIONAL_HEADER] = 0x0B;                                  // PE32 magic.
        bytes[OPTIONAL_HEADER + 1] = 0x01;
        put32(OPTIONAL_HEADER + 96 + 14 * 8, 0x2000);                   // COM descriptor RVA.
        put32(OPTIONAL_HEADER + 96 + 14 * 8 + 4, 0x48);
        const auto section {OPTIONAL_HEADER + 224};
        put32(section + 8, 0x1000);                                     // Virtual size.
        put32(section + 12, 0x2000);                                    // Virtual address.
        put32(section + 16, 0x200);                                     // Raw size.
        put32(section + 20, CLR_HEADER_FILE_OFFSET);                    // Raw pointer.

        if (size >= CLR_HEADER_FILE_OFFSET + 20)
        {
            put32(CLR_HEADER_FILE_OFFSET + 16, clrFlags);
        }

        return bytes;
    }

    constexpr uint32_t CLR_ILONLY {0x1};
    constexpr uint32_t CLR_32BITREQUIRED {0x2};
    constexpr uint32_t CLR_32BITPREFERRED {0x20000};

    // Registry key stand-in that counts what is read from it.
    struct FakeEntryRegistry
    {
        std::map<std::string, std::string> strings;
        std::map<std::string, DWORD> dwords;
        mutable std::vector<std::string> reads;
        bool throws {false};

        bool string(const std::string& name, std::string& value) const
        {
            reads.push_back(name);

            if (throws)
            {
                throw std::runtime_error {"registry"};
            }

            const auto it {strings.find(name)};

            if (it == strings.end())
            {
                return false;
            }

            value = it->second;
            return true;
        }

        bool dword(const std::string& name, DWORD& value) const
        {
            reads.push_back(name);
            const auto it {dwords.find(name)};

            if (it == dwords.end())
            {
                return false;
            }

            value = it->second;
            return true;
        }
    };
}

class SysInfoWinArchitectureTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            FakeProbes::reset();
        }

        void TearDown() override
        {
            FakeProbes::reset();
        }
};

TEST_F(SysInfoWinArchitectureTest, PeMachineMapping)
{
    EXPECT_EQ("arm64", fromPeMachine(0xAA64));
    EXPECT_EQ("x86_64", fromPeMachine(0x8664));
    EXPECT_EQ("i686", fromPeMachine(0x014C));
    EXPECT_EQ("arm", fromPeMachine(0x01C4));
    EXPECT_EQ("", fromPeMachine(0x0200));
    EXPECT_EQ("", fromPeMachine(0));
}

TEST_F(SysInfoWinArchitectureTest, MsiTemplateMapping)
{
    EXPECT_EQ("arm64", fromMsiTemplate("Arm64;1033"));
    EXPECT_EQ("x86_64", fromMsiTemplate("x64;1033"));
    EXPECT_EQ("x86_64", fromMsiTemplate("Amd64;1033"));
    EXPECT_EQ("i686", fromMsiTemplate("Intel;1033"));
    EXPECT_EQ("arm", fromMsiTemplate("Arm;1033"));
    EXPECT_EQ("arm64", fromMsiTemplate("ARM64;"));
    EXPECT_EQ("arm64", fromMsiTemplate("Arm64"));
    // Several platforms, none, or one with no value.
    EXPECT_EQ("", fromMsiTemplate("Intel,x64;1033"));
    EXPECT_EQ("", fromMsiTemplate(";1033"));
    EXPECT_EQ("", fromMsiTemplate(""));
    EXPECT_EQ("", fromMsiTemplate("Intel64;1033"));
}

TEST_F(SysInfoWinArchitectureTest, RegistryViewMapping)
{
    EXPECT_EQ("x86_64", fromRegistryView(KEY_WOW64_64KEY));
    EXPECT_EQ("i686", fromRegistryView(KEY_WOW64_32KEY));
    EXPECT_EQ(UNKNOWN_VALUE, fromRegistryView(0));
}

TEST_F(SysInfoWinArchitectureTest, HostIsArm64OnlyForArm64)
{
    EXPECT_TRUE(isArm64Host("ARM64"));
    EXPECT_FALSE(isArm64Host("AMD64"));
    EXPECT_FALSE(isArm64Host("x86"));
    EXPECT_FALSE(isArm64Host(""));
}

TEST_F(SysInfoWinArchitectureTest, ParsePeMachine)
{
    EXPECT_EQ(std::optional<WORD> {0xAA64}, parsePeMachine(peImage(0xAA64)));
    EXPECT_EQ(std::optional<WORD> {0x8664}, parsePeMachine(peImage(0x8664, 0x100)));
    EXPECT_EQ(std::optional<WORD> {0x014C}, parsePeMachine(peImage(0x014C)));
}

TEST_F(SysInfoWinArchitectureTest, ParsePeMachineRejectsWhatIsNotAnImage)
{
    EXPECT_EQ(std::nullopt, parsePeMachine({}));
    EXPECT_EQ(std::nullopt, parsePeMachine(std::vector<unsigned char>(32, 'M')));

    auto noMagic {peImage(0xAA64)};
    noMagic[0] = 'Z';
    EXPECT_EQ(std::nullopt, parsePeMachine(noMagic));

    auto noSignature {peImage(0xAA64)};
    noSignature[0x80] = 'X';
    EXPECT_EQ(std::nullopt, parsePeMachine(noSignature));

    // The PE header lies beyond what was read, or past the end of the file.
    EXPECT_EQ(std::nullopt, parsePeMachine(peImage(0xAA64, 0x1000, 0x200)));
    EXPECT_EQ(std::nullopt, parsePeMachine(peImage(0xAA64, 0x1FE, 0x200)));
    auto hugeOffset {peImage(0xAA64)};
    hugeOffset[0x3C] = hugeOffset[0x3D] = hugeOffset[0x3E] = hugeOffset[0x3F] = 0xFF;
    EXPECT_EQ(std::nullopt, parsePeMachine(hugeOffset));
}

TEST_F(SysInfoWinArchitectureTest, ParseDisplayIcon)
{
    EXPECT_EQ("C:\\Program Files\\App\\app.exe", parseDisplayIcon("C:\\Program Files\\App\\app.exe"));
    EXPECT_EQ("C:\\Program Files\\App\\app.exe", parseDisplayIcon("C:\\Program Files\\App\\app.exe,0"));
    EXPECT_EQ("C:\\Program Files\\App\\app.exe", parseDisplayIcon("C:\\Program Files\\App\\app.exe,-101"));
    EXPECT_EQ("C:\\Program Files\\App\\app.exe", parseDisplayIcon("\"C:\\Program Files\\App\\app.exe\""));
    EXPECT_EQ("C:\\Program Files\\App\\app.exe", parseDisplayIcon("\"C:\\Program Files\\App\\app.exe\",1"));
    EXPECT_EQ("C:\\Program Files\\App\\APP.EXE", parseDisplayIcon("  C:\\Program Files\\App\\APP.EXE,0  "));
    EXPECT_EQ("%ProgramFiles%\\App\\app.exe", parseDisplayIcon("%ProgramFiles%\\App\\app.exe,0"));
    // Not an executable.
    EXPECT_EQ("", parseDisplayIcon("C:\\Program Files\\App\\app.ico"));
    EXPECT_EQ("", parseDisplayIcon("C:\\Windows\\System32\\shell32.dll,3"));
    EXPECT_EQ("", parseDisplayIcon(""));
    EXPECT_EQ("", parseDisplayIcon("\""));
}

TEST_F(SysInfoWinArchitectureTest, AuxiliaryExecutables)
{
    EXPECT_TRUE(isAuxiliaryExecutable("C:\\App\\unins000.exe"));
    EXPECT_TRUE(isAuxiliaryExecutable("C:\\App\\Uninstall.exe"));
    EXPECT_TRUE(isAuxiliaryExecutable("C:\\App\\uninst.exe"));
    EXPECT_TRUE(isAuxiliaryExecutable("C:\\App\\Setup.exe"));
    EXPECT_TRUE(isAuxiliaryExecutable("C:\\App\\Update.exe"));
    EXPECT_TRUE(isAuxiliaryExecutable("setup.exe"));
    EXPECT_FALSE(isAuxiliaryExecutable("C:\\App\\app.exe"));
    EXPECT_FALSE(isAuxiliaryExecutable("C:\\Setup\\app.exe"));
}

TEST_F(SysInfoWinArchitectureTest, ProductCode)
{
    EXPECT_TRUE(isProductCode(PRODUCT_CODE));
    EXPECT_TRUE(isProductCode("{90160000-008c-0000-1000-0000000ff1ce}"));
    EXPECT_FALSE(isProductCode("Microsoft Edge"));
    EXPECT_FALSE(isProductCode("{90160000-008C-0000-1000-0000000FF1CE"));
    EXPECT_FALSE(isProductCode("{90160000008C-0000-1000-0000-0000000FF1CE}"));
    EXPECT_FALSE(isProductCode("{9016000G-008C-0000-1000-0000000FF1CE}"));
    EXPECT_FALSE(isProductCode(""));
}

TEST_F(SysInfoWinArchitectureTest, NativePathOfAnX86Process)
{
    const auto expand {[](const std::string & path)
    {
        return path;
    }};

    EXPECT_EQ("%ProgramW6432%\\App\\app.exe", toNativePath("%ProgramFiles%\\App\\app.exe", true, expand));
    EXPECT_EQ("%ProgramW6432%\\App\\app.exe", toNativePath("%programfiles%\\App\\app.exe", true, expand));
    EXPECT_EQ("%CommonProgramW6432%\\App\\app.exe", toNativePath("%CommonProgramFiles%\\App\\app.exe", true, expand));
    EXPECT_EQ("%ProgramFiles(x86)%\\App\\app.exe", toNativePath("%ProgramFiles(x86)%\\App\\app.exe", true, expand));
    EXPECT_EQ("C:\\Windows\\Sysnative\\app.exe", toNativePath("C:\\Windows\\System32\\app.exe", true, expand));
    EXPECT_EQ("D:\\Windows\\Sysnative\\app.exe", toNativePath("D:\\WINDOWS\\SYSTEM32\\app.exe", true, expand));
    EXPECT_EQ("C:\\Windows\\SysWOW64\\app.exe", toNativePath("C:\\Windows\\SysWOW64\\app.exe", true, expand));
    EXPECT_EQ("C:\\App\\Windows\\System32\\app.exe", toNativePath("C:\\App\\Windows\\System32\\app.exe", true, expand));
}

TEST_F(SysInfoWinArchitectureTest, NativePathExpandsBeforeRedirecting)
{
    FakeProbes::environment["%SystemRoot%"] = "C:\\Windows";

    EXPECT_EQ("C:\\Windows\\Sysnative\\app.exe", toNativePath("%SystemRoot%\\System32\\app.exe", true, &FakeProbes::expandEnvironment));
}

TEST_F(SysInfoWinArchitectureTest, NativePathOfANativeProcessIsUntouched)
{
    const auto expand {[](const std::string & path)
    {
        return path;
    }};

    EXPECT_EQ("%ProgramFiles%\\App\\app.exe", toNativePath("%ProgramFiles%\\App\\app.exe", false, expand));
    EXPECT_EQ("C:\\Windows\\System32\\app.exe", toNativePath("C:\\Windows\\System32\\app.exe", false, expand));
}

TEST_F(SysInfoWinArchitectureTest, MsiPlatformWinsOverTheExecutable)
{
    FakeProbes::msiPlatforms[PRODUCT_CODE] = "x64;1033";
    FakeProbes::machines["C:\\App\\app.exe"] = PE_MACHINE_ARM64;

    const UninstallEntry entry {PRODUCT_CODE, true, "C:\\App\\app.exe,0", "C:\\App"};

    EXPECT_EQ("x86_64", fromProgram<FakeProbes>(entry));
    EXPECT_TRUE(FakeProbes::peQueries.empty());
}

TEST_F(SysInfoWinArchitectureTest, MsiProductWithNoExecutable)
{
    FakeProbes::msiPlatforms[PRODUCT_CODE] = "Arm64;1033";

    EXPECT_EQ("arm64", fromProgram<FakeProbes>({PRODUCT_CODE, true, "", ""}));
}

TEST_F(SysInfoWinArchitectureTest, MsiIsOnlyAskedForMsiProducts)
{
    FakeProbes::msiPlatforms[PRODUCT_CODE] = "Arm64;1033";

    // Not flagged as a Windows Installer product, or not named after a product code.
    EXPECT_EQ("", fromProgram<FakeProbes>({PRODUCT_CODE, false, "", ""}));
    EXPECT_EQ("", fromProgram<FakeProbes>({"Contoso App", true, "", ""}));
    EXPECT_TRUE(FakeProbes::msiQueries.empty());
}

TEST_F(SysInfoWinArchitectureTest, UnusableMsiPlatformFallsToTheExecutable)
{
    FakeProbes::msiPlatforms[PRODUCT_CODE] = "Intel,x64;1033";
    FakeProbes::machines["C:\\App\\app.exe"] = PE_MACHINE_ARM64;

    EXPECT_EQ("arm64", fromProgram<FakeProbes>({PRODUCT_CODE, true, "C:\\App\\app.exe,0", ""}));
}

TEST_F(SysInfoWinArchitectureTest, DisplayIconExecutable)
{
    FakeProbes::machines["C:\\Program Files\\App\\app.exe"] = PE_MACHINE_ARM64;

    EXPECT_EQ("arm64", fromProgram<FakeProbes>({"App", false, "\"C:\\Program Files\\App\\app.exe\",0", ""}));
}

TEST_F(SysInfoWinArchitectureTest, InstallLocationMainExecutable)
{
    FakeProbes::mainExecutables["C:\\Program Files\\App"] = "C:\\Program Files\\App\\app.exe";
    FakeProbes::machines["C:\\Program Files\\App\\app.exe"] = PE_MACHINE_AMD64;

    EXPECT_EQ("x86_64", fromProgram<FakeProbes>({"App", false, "C:\\Program Files\\App\\app.ico", "C:\\Program Files\\App"}));
    EXPECT_EQ("x86_64", fromProgram<FakeProbes>({"App", false, "", "\"C:\\Program Files\\App\""}));
}

TEST_F(SysInfoWinArchitectureTest, UnreadableIconExecutableFallsToInstallLocation)
{
    FakeProbes::mainExecutables["C:\\App"] = "C:\\App\\app.exe";
    FakeProbes::machines["C:\\App\\app.exe"] = PE_MACHINE_ARM64;

    EXPECT_EQ("arm64", fromProgram<FakeProbes>({"App", false, "C:\\App\\gone.exe", "C:\\App"}));
}

TEST_F(SysInfoWinArchitectureTest, InstallerIconIsNotTheProgram)
{
    FakeProbes::machines["C:\\App\\unins000.exe"] = PE_MACHINE_AMD64;
    FakeProbes::mainExecutables["C:\\App"] = "C:\\App\\app.exe";
    FakeProbes::machines["C:\\App\\app.exe"] = PE_MACHINE_ARM64;

    EXPECT_EQ("arm64", fromProgram<FakeProbes>({"App", false, "C:\\App\\unins000.exe", "C:\\App"}));
    EXPECT_EQ(std::vector<std::string> {"C:\\App\\app.exe"}, FakeProbes::peQueries);
}

TEST_F(SysInfoWinArchitectureTest, UnknownPeMachineFallsThrough)
{
    FakeProbes::machines["C:\\App\\app.exe"] = 0x0200;

    EXPECT_EQ("", fromProgram<FakeProbes>({"App", false, "C:\\App\\app.exe", ""}));
}

TEST_F(SysInfoWinArchitectureTest, NothingToReadFallsThrough)
{
    EXPECT_EQ("", fromProgram<FakeProbes>({"App", false, "", ""}));
    EXPECT_EQ("", fromProgram<FakeProbes>({"App", false, "", UNKNOWN_VALUE}));
}

TEST_F(SysInfoWinArchitectureTest, OnlyLocalFixedPathsAreRead)
{
    FakeProbes::machines["C:\\App\\app.exe"] = PE_MACHINE_ARM64;
    FakeProbes::nonLocalPaths.insert("C:\\App\\app.exe");
    FakeProbes::nonLocalPaths.insert("E:\\App");
    FakeProbes::mainExecutables["E:\\App"] = "E:\\App\\app.exe";
    FakeProbes::machines["E:\\App\\app.exe"] = PE_MACHINE_ARM64;

    EXPECT_EQ("", fromProgram<FakeProbes>({"App", false, "C:\\App\\app.exe", "E:\\App"}));
    EXPECT_EQ("", fromProgram<FakeProbes>({"App", false, "\\\\server\\share\\app.exe", "\\\\server\\share"}));
    EXPECT_TRUE(FakeProbes::peQueries.empty());
}

TEST_F(SysInfoWinArchitectureTest, System32IconIsReadFromSysnative)
{
    FakeProbes::environment["%SystemRoot%"] = "C:\\Windows";
    FakeProbes::machines["C:\\Windows\\Sysnative\\tool.exe"] = PE_MACHINE_ARM64;
    FakeProbes::machines["C:\\Windows\\System32\\tool.exe"] = PE_MACHINE_I386;

    EXPECT_EQ("arm64", fromProgram<FakeProbes>({"Tool", false, "%SystemRoot%\\System32\\tool.exe,0", ""}));
    EXPECT_EQ(std::vector<std::string> {"C:\\Windows\\Sysnative\\tool.exe"}, FakeProbes::peQueries);
}

TEST_F(SysInfoWinArchitectureTest, ProgramFilesIsNotTheX86Folder)
{
    FakeProbes::environment["%ProgramW6432%"] = "C:\\Program Files";
    FakeProbes::environment["%ProgramFiles%"] = "C:\\Program Files (x86)";
    FakeProbes::machines["C:\\Program Files\\App\\app.exe"] = PE_MACHINE_ARM64;

    EXPECT_EQ("arm64", fromProgram<FakeProbes>({"App", false, "%ProgramFiles%\\App\\app.exe", ""}));
}

TEST_F(SysInfoWinArchitectureTest, NativeProcessKeepsItsPaths)
{
    FakeProbes::x86 = false;
    FakeProbes::machines["C:\\Windows\\System32\\tool.exe"] = PE_MACHINE_ARM64;

    EXPECT_EQ("arm64", fromProgram<FakeProbes>({"Tool", false, "C:\\Windows\\System32\\tool.exe", ""}));
}

TEST_F(SysInfoWinArchitectureTest, AFailingProbeNeverEscapes)
{
    FakeProbes::throwOnMsi = true;

    EXPECT_NO_THROW(EXPECT_EQ("", fromProgram<FakeProbes>({PRODUCT_CODE, true, "", ""})));
    EXPECT_EQ("x86_64", architecture<FakeProbes>(true, KEY_WOW64_64KEY, {PRODUCT_CODE, true, "", ""}));
}

TEST_F(SysInfoWinArchitectureTest, Arm64HostUsesTheProgram)
{
    FakeProbes::machines["C:\\App\\app.exe"] = PE_MACHINE_ARM64;

    const UninstallEntry entry {"App", false, "C:\\App\\app.exe", ""};

    EXPECT_EQ("arm64", architecture<FakeProbes>(true, KEY_WOW64_64KEY, entry));
    EXPECT_EQ("arm64", architecture<FakeProbes>(true, KEY_WOW64_32KEY, entry));
    EXPECT_EQ("arm64", architecture<FakeProbes>(true, 0, entry));
}

TEST_F(SysInfoWinArchitectureTest, Arm64HostWithNothingToReadKeepsTheView)
{
    const UninstallEntry entry {"App", false, "", ""};

    EXPECT_EQ("x86_64", architecture<FakeProbes>(true, KEY_WOW64_64KEY, entry));
    EXPECT_EQ("i686", architecture<FakeProbes>(true, KEY_WOW64_32KEY, entry));
    EXPECT_EQ(UNKNOWN_VALUE, architecture<FakeProbes>(true, 0, entry));
}

TEST_F(SysInfoWinArchitectureTest, OtherHostsKeepTheView)
{
    // The program is ARM64 and an MSI says so, but the host is not: today's values, and nothing is read.
    FakeProbes::machines["C:\\App\\app.exe"] = PE_MACHINE_ARM64;
    FakeProbes::msiPlatforms[PRODUCT_CODE] = "Arm64;1033";

    const UninstallEntry entry {PRODUCT_CODE, true, "C:\\App\\app.exe", "C:\\App"};

    EXPECT_EQ("x86_64", architecture<FakeProbes>(false, KEY_WOW64_64KEY, entry));
    EXPECT_EQ("i686", architecture<FakeProbes>(false, KEY_WOW64_32KEY, entry));
    EXPECT_EQ(UNKNOWN_VALUE, architecture<FakeProbes>(false, 0, entry));
    EXPECT_TRUE(FakeProbes::msiQueries.empty());
    EXPECT_TRUE(FakeProbes::peQueries.empty());
}

TEST_F(SysInfoWinArchitectureTest, AnyCpuAssemblyHasNoMachine)
{
    EXPECT_EQ(std::nullopt, parsePeMachine(managedImage(CLR_ILONLY)));
}

TEST_F(SysInfoWinArchitectureTest, ManagedAssemblyTiedToX86KeepsItsMachine)
{
    EXPECT_EQ(std::optional<WORD> {PE_MACHINE_I386}, parsePeMachine(managedImage(CLR_ILONLY | CLR_32BITREQUIRED)));
    EXPECT_EQ(std::optional<WORD> {PE_MACHINE_I386}, parsePeMachine(managedImage(CLR_ILONLY | CLR_32BITPREFERRED)));
    // Mixed mode (C++/CLI): not IL only.
    EXPECT_EQ(std::optional<WORD> {PE_MACHINE_I386}, parsePeMachine(managedImage(0)));
}

TEST_F(SysInfoWinArchitectureTest, ClrHeaderBeyondTheBytesReadIsNotGuessed)
{
    // The CLR header is in the file but past what was read.
    EXPECT_EQ(std::nullopt, parsePeMachine(managedImage(CLR_ILONLY | CLR_32BITREQUIRED, CLR_HEADER_FILE_OFFSET + 8)));
}

TEST_F(SysInfoWinArchitectureTest, ClrDirectoryOutsideEverySectionIsNotGuessed)
{
    auto image {managedImage(CLR_ILONLY | CLR_32BITREQUIRED)};
    image[0x80 + 24 + 96 + 14 * 8 + 1] = 0x90;  // RVA 0x9000: no section holds it.

    EXPECT_EQ(std::nullopt, parsePeMachine(image));
}

TEST_F(SysInfoWinArchitectureTest, ManagedImageOfAnotherMachineIsNotInspected)
{
    auto image {managedImage(CLR_ILONLY)};
    image[0x84] = 0x64;
    image[0x85] = 0x86;

    EXPECT_EQ(std::optional<WORD> {PE_MACHINE_AMD64}, parsePeMachine(image));
}

TEST_F(SysInfoWinArchitectureTest, AnyCpuProgramFallsThrough)
{
    FakeProbes::machines["C:\\App\\app.exe"] = PE_MACHINE_I386;
    FakeProbes::anyCpu.insert("C:\\App\\app.exe");

    EXPECT_EQ("x86_64", architecture<FakeProbes>(true, KEY_WOW64_64KEY, {"App", false, "C:\\App\\app.exe", ""}));
}

TEST_F(SysInfoWinArchitectureTest, InstallerCachePath)
{
    EXPECT_TRUE(isInstallerCachePath("C:\\Windows\\Installer\\{90160000-008C-0000-1000-0000000FF1CE}\\icon.exe"));
    EXPECT_TRUE(isInstallerCachePath("D:\\WINDOWS\\INSTALLER\\x.exe"));
    EXPECT_FALSE(isInstallerCachePath("C:\\Program Files\\App\\app.exe"));
    EXPECT_FALSE(isInstallerCachePath("C:\\Program Files\\Installer\\app.exe"));
}

TEST_F(SysInfoWinArchitectureTest, InstallerIconStubIsNotTheProgram)
{
    FakeProbes::environment["%SystemRoot%"] = "C:\\Windows";
    FakeProbes::machines["C:\\Windows\\Installer\\{90160000-008C-0000-1000-0000000FF1CE}\\icon.exe"] = PE_MACHINE_I386;
    FakeProbes::mainExecutables["C:\\App"] = "C:\\App\\app.exe";
    FakeProbes::machines["C:\\App\\app.exe"] = PE_MACHINE_ARM64;

    const std::string icon {"%SystemRoot%\\Installer\\{90160000-008C-0000-1000-0000000FF1CE}\\icon.exe"};

    EXPECT_EQ("arm64", fromProgram<FakeProbes>({"App", false, "C:\\Windows\\Installer\\{90160000-008C-0000-1000-0000000FF1CE}\\icon.exe", "C:\\App"}));
    EXPECT_EQ(std::vector<std::string> {"C:\\App\\app.exe"}, FakeProbes::peQueries);

    // Nothing else to read: the stub is not consulted, so the caller keeps the view.
    FakeProbes::peQueries.clear();
    EXPECT_EQ("", fromProgram<FakeProbes>({"App", false, "C:\\Windows\\Installer\\{90160000-008C-0000-1000-0000000FF1CE}\\icon.exe", ""}));
    EXPECT_TRUE(FakeProbes::peQueries.empty());
}

TEST_F(SysInfoWinArchitectureTest, EntryOfAnArm64HostReadsTheKey)
{
    FakeEntryRegistry registry;
    registry.strings["DisplayIcon"] = "C:\\App\\app.exe,0";
    FakeProbes::machines["C:\\App\\app.exe"] = PE_MACHINE_ARM64;

    EXPECT_EQ("arm64", (entryArchitecture<FakeEntryRegistry, FakeProbes>(registry, "App", UNKNOWN_VALUE, KEY_WOW64_64KEY)));
    EXPECT_EQ((std::vector<std::string> {"DisplayIcon", "WindowsInstaller"}), registry.reads);
}

TEST_F(SysInfoWinArchitectureTest, EntryOfAnMsiProduct)
{
    FakeEntryRegistry registry;
    registry.dwords["WindowsInstaller"] = 1;
    FakeProbes::msiPlatforms[PRODUCT_CODE] = "Arm64;1033";

    EXPECT_EQ("arm64", (entryArchitecture<FakeEntryRegistry, FakeProbes>(registry, PRODUCT_CODE, UNKNOWN_VALUE, KEY_WOW64_64KEY)));
    EXPECT_EQ((std::vector<std::string> {PRODUCT_CODE}), FakeProbes::msiQueries);
}

TEST_F(SysInfoWinArchitectureTest, EntryNotFlaggedAsWindowsInstallerSkipsMsi)
{
    FakeEntryRegistry registry;
    registry.dwords["WindowsInstaller"] = 0;
    FakeProbes::msiPlatforms[PRODUCT_CODE] = "Arm64;1033";

    EXPECT_EQ("x86_64", (entryArchitecture<FakeEntryRegistry, FakeProbes>(registry, PRODUCT_CODE, UNKNOWN_VALUE, KEY_WOW64_64KEY)));
    EXPECT_TRUE(FakeProbes::msiQueries.empty());
}

TEST_F(SysInfoWinArchitectureTest, EntryLocationIsTheInstallLocation)
{
    FakeEntryRegistry registry;
    FakeProbes::mainExecutables["C:\\Program Files\\App"] = "C:\\Program Files\\App\\app.exe";
    FakeProbes::machines["C:\\Program Files\\App\\app.exe"] = PE_MACHINE_ARM64;

    EXPECT_EQ("arm64", (entryArchitecture<FakeEntryRegistry, FakeProbes>(registry, "App", "C:\\Program Files\\App", KEY_WOW64_32KEY)));
    // A key with no InstallLocation carries UNKNOWN_VALUE, which is not a folder.
    FakeProbes::mainExecutables[UNKNOWN_VALUE] = "C:\\Program Files\\App\\app.exe";
    EXPECT_EQ("i686", (entryArchitecture<FakeEntryRegistry, FakeProbes>(registry, "App", UNKNOWN_VALUE, KEY_WOW64_32KEY)));
}

TEST_F(SysInfoWinArchitectureTest, EntryOfAnotherHostNeverReadsTheKey)
{
    FakeProbes::arm64 = false;
    FakeEntryRegistry registry;
    registry.strings["DisplayIcon"] = "C:\\App\\app.exe";
    registry.dwords["WindowsInstaller"] = 1;
    FakeProbes::machines["C:\\App\\app.exe"] = PE_MACHINE_ARM64;
    FakeProbes::msiPlatforms[PRODUCT_CODE] = "Arm64;1033";

    EXPECT_EQ("x86_64", (entryArchitecture<FakeEntryRegistry, FakeProbes>(registry, PRODUCT_CODE, "C:\\App", KEY_WOW64_64KEY)));
    EXPECT_EQ("i686", (entryArchitecture<FakeEntryRegistry, FakeProbes>(registry, PRODUCT_CODE, "C:\\App", KEY_WOW64_32KEY)));
    EXPECT_EQ(UNKNOWN_VALUE, (entryArchitecture<FakeEntryRegistry, FakeProbes>(registry, PRODUCT_CODE, "C:\\App", 0)));
    EXPECT_TRUE(registry.reads.empty());
    EXPECT_TRUE(FakeProbes::msiQueries.empty());
    EXPECT_TRUE(FakeProbes::peQueries.empty());
}

TEST_F(SysInfoWinArchitectureTest, EntryWithAnUnreadableKeyKeepsTheView)
{
    FakeEntryRegistry registry;
    registry.throws = true;

    EXPECT_NO_THROW(EXPECT_EQ("x86_64", (entryArchitecture<FakeEntryRegistry, FakeProbes>(registry, "App", UNKNOWN_VALUE, KEY_WOW64_64KEY))));
}

/*
 * The real reader, against files on disk.
 */
class SysInfoWinPeReaderTest : public ::testing::Test
{
    protected:
        void SetUp() override
        {
            m_directory = std::filesystem::temp_directory_path() / "wazuh_pe_reader_test";
            std::filesystem::remove_all(m_directory);
            std::filesystem::create_directory(m_directory);
        }

        void TearDown() override
        {
            SetEnvironmentVariableA("WAZUH_ARCH_TEST", nullptr);
            std::filesystem::remove_all(m_directory);
        }

        std::string write(const std::string& name, const std::vector<unsigned char>& bytes) const
        {
            const auto path {m_directory / name};
            std::ofstream file {path, std::ios::binary};
            file.write(reinterpret_cast<const char*>(bytes.data()), static_cast<std::streamsize>(bytes.size()));
            return path.string();
        }

        std::filesystem::path m_directory;
};

TEST_F(SysInfoWinPeReaderTest, ReadsTheMachineOfAnImage)
{
    EXPECT_EQ(std::optional<WORD> {PE_MACHINE_ARM64}, PeMachineReader::read(write("arm64.exe", peImage(PE_MACHINE_ARM64))));
    EXPECT_EQ(std::optional<WORD> {PE_MACHINE_AMD64}, PeMachineReader::read(write("x64.exe", peImage(PE_MACHINE_AMD64))));
    EXPECT_EQ(std::optional<WORD> {PE_MACHINE_I386}, PeMachineReader::read(write("x86.exe", peImage(PE_MACHINE_I386))));
}

TEST_F(SysInfoWinPeReaderTest, ReadsOnlyTheHeaders)
{
    // The headers lie inside the bytes read, however large the file is.
    EXPECT_EQ(std::optional<WORD> {PE_MACHINE_ARM64}, PeMachineReader::read(write("big.exe", peImage(PE_MACHINE_ARM64, 0x80, PE_HEADER_READ_SIZE * 8))));
    // The same image with its PE header just beyond the read size is not seen: nothing past that is read.
    EXPECT_EQ(std::nullopt, PeMachineReader::read(write("far.exe", peImage(PE_MACHINE_ARM64, PE_HEADER_READ_SIZE, PE_HEADER_READ_SIZE * 8))));
    // And just inside it, it is.
    EXPECT_EQ(std::optional<WORD> {PE_MACHINE_ARM64}, PeMachineReader::read(write("near.exe", peImage(PE_MACHINE_ARM64, PE_HEADER_READ_SIZE - 8, PE_HEADER_READ_SIZE * 8))));
}

TEST_F(SysInfoWinPeReaderTest, AReparsePointIsNotFollowed)
{
    const auto target {write("target.exe", peImage(PE_MACHINE_ARM64))};
    const auto link {m_directory / "link.exe"};
    std::error_code error;
    std::filesystem::create_symlink(target, link, error);

    if (error)
    {
        GTEST_SKIP() << "Symbolic links cannot be created here: " << error.message();
    }

    const auto attributes {GetFileAttributesW(link.wstring().c_str())};

    if (attributes == INVALID_FILE_ATTRIBUTES)
    {
        GTEST_SKIP() << "The symbolic link cannot be opened here";
    }

    // The target on its own is read, the link to it is not.
    EXPECT_EQ(std::optional<WORD> {PE_MACHINE_ARM64}, PeMachineReader::read(target));
    EXPECT_EQ(std::nullopt, PeMachineReader::read(link.string()));
}

TEST_F(SysInfoWinPeReaderTest, UnreadableInputIsNothing)
{
    EXPECT_EQ(std::nullopt, PeMachineReader::read((m_directory / "missing.exe").string()));
    EXPECT_EQ(std::nullopt, PeMachineReader::read(write("empty.exe", {})));
    EXPECT_EQ(std::nullopt, PeMachineReader::read(write("text.exe", std::vector<unsigned char>(256, 'a'))));
    EXPECT_EQ(std::nullopt, PeMachineReader::read(m_directory.string()));
}

TEST_F(SysInfoWinPeReaderTest, ReadsAFileOpenedByAnotherProcess)
{
    const auto path {write("busy.exe", peImage(PE_MACHINE_ARM64))};
    const auto handle {CreateFileA(path.c_str(), GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                   nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr)};
    ASSERT_NE(INVALID_HANDLE_VALUE, handle);

    EXPECT_EQ(std::optional<WORD> {PE_MACHINE_ARM64}, PeMachineReader::read(path));

    CloseHandle(handle);
}

TEST_F(SysInfoWinPeReaderTest, MainExecutableIsTheLargestProgram)
{
    write("small.exe", peImage(PE_MACHINE_I386, 0x80, 0x100));
    write("app.exe", peImage(PE_MACHINE_ARM64, 0x80, 0x800));
    write("unins000.exe", peImage(PE_MACHINE_I386, 0x80, 0x4000));
    write("Setup.exe", peImage(PE_MACHINE_I386, 0x80, 0x4000));
    write("update.EXE", peImage(PE_MACHINE_I386, 0x80, 0x4000));
    write("big.dll", peImage(PE_MACHINE_I386, 0x80, 0x4000));
    std::filesystem::create_directory(m_directory / "bin.exe");

    EXPECT_EQ((m_directory / "app.exe").string(), Probes::mainExecutable(m_directory.string()));
    EXPECT_EQ((m_directory / "app.exe").string(), Probes::mainExecutable(m_directory.string() + "\\"));
}

TEST_F(SysInfoWinPeReaderTest, MainExecutableOfAFolderWithNone)
{
    write("readme.txt", {'a'});

    EXPECT_EQ("", Probes::mainExecutable(m_directory.string()));
    EXPECT_EQ("", Probes::mainExecutable((m_directory / "missing").string()));
}

TEST_F(SysInfoWinPeReaderTest, ExpandsEnvironmentVariables)
{
    SetEnvironmentVariableA("WAZUH_ARCH_TEST", "C:\\Somewhere");

    EXPECT_EQ("C:\\Somewhere\\app.exe", Probes::expandEnvironment("%WAZUH_ARCH_TEST%\\app.exe"));
    EXPECT_EQ("C:\\plain\\app.exe", Probes::expandEnvironment("C:\\plain\\app.exe"));
}

TEST_F(SysInfoWinPeReaderTest, ExpandsNonAsciiPaths)
{
    // UTF-8 for a path with Japanese, Chinese and accented characters.
    const std::string folder {"C:\\\xE3\x83\x97\xE3\x83\xAD\xE3\x82\xB0\xE3\x83\xA9\xE3\x83\xA0\\\xE4\xB8\xAD\xE6\x96\x87\\caf\xC3\xA9"};
    SetEnvironmentVariableW(L"WAZUH_ARCH_TEST", Utils::EncodingWindowsHelper::stringToWStringUTF8(folder).c_str());

    EXPECT_EQ(folder + "\\app.exe", Probes::expandEnvironment("%WAZUH_ARCH_TEST%\\app.exe"));
    // Characters outside the variable are kept as they are.
    EXPECT_EQ(folder + "\\\xE3\x83\x97.exe", Probes::expandEnvironment("%WAZUH_ARCH_TEST%\\\xE3\x83\x97.exe"));
}

TEST_F(SysInfoWinPeReaderTest, MsiPlatformOfAnUnknownProductIsEmpty)
{
    EXPECT_EQ("", MsiPlatformReader::read("{00000000-0000-0000-0000-000000000000}"));
}
