/*
 * Wazuh shared modules utils
 * Copyright (C) Wazuh Inc.
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of either the GNU General Public License, version 2, or
 * the GNU Affero General Public License, version 3 or (at your option) any
 * later version, both as published by the Free Software Foundation.
 *
 * SPDX-License-Identifier: GPL-2.0-only OR AGPL-3.0-or-later
 */

#include "stringHelper_test.h"
#include "stringHelper.h"
#include <sstream>
#if __cplusplus >= 201703L
#include <string_view>
using namespace std::string_view_literals;
#endif

void StringUtilsTest::SetUp() {};

void StringUtilsTest::TearDown() {};

TEST_F(StringUtilsTest, SanitizeUtf8KeepsValidText)
{
    const std::string valid {"ascii \xC3\xB1 \xE2\x82\xAC \xF0\x9F\x98\x80 \xED\x9F\xBF \xF4\x8F\xBF\xBF"};

    EXPECT_EQ(Utils::sanitizeUtf8(valid), valid);
    EXPECT_EQ(Utils::sanitizeUtf8(""), "");
}

TEST_F(StringUtilsTest, SanitizeUtf8ReplacesInvalidBytes)
{
    const std::string replacement {"\xEF\xBF\xBD"};

    // Stray bytes and lone continuation bytes.
    EXPECT_EQ(Utils::sanitizeUtf8("a\xFFz"), "a" + replacement + "z");
    EXPECT_EQ(Utils::sanitizeUtf8("\x80"), replacement);
    // Truncated sequences, including at the end of the string.
    EXPECT_EQ(Utils::sanitizeUtf8("\xC3"), replacement);
    EXPECT_EQ(Utils::sanitizeUtf8("\xE2\x82 x"), replacement + replacement + " x");
    EXPECT_EQ(Utils::sanitizeUtf8("\xF0\x9F\x98"), replacement + replacement + replacement);
    // Overlong forms.
    EXPECT_EQ(Utils::sanitizeUtf8("\xC0\xAF"), replacement + replacement);
    EXPECT_EQ(Utils::sanitizeUtf8("\xE0\x80\xAF"), replacement + replacement + replacement);
    EXPECT_EQ(Utils::sanitizeUtf8("\xF0\x80\x80\xAF"), replacement + replacement + replacement + replacement);
    // UTF-16 surrogates and code points above U+10FFFF.
    EXPECT_EQ(Utils::sanitizeUtf8("\xED\xA0\x80"), replacement + replacement + replacement);
    EXPECT_EQ(Utils::sanitizeUtf8("\xF4\x90\x80\x80"), replacement + replacement + replacement + replacement);
    EXPECT_EQ(Utils::sanitizeUtf8("\xF5\x80\x80\x80"), replacement + replacement + replacement + replacement);
}

TEST_F(StringUtilsTest, CheckReplacement)
{
    std::string string_base {"hello_world"};
    const auto retVal {Utils::replaceAll(string_base, "hello_", "bye_")};
    EXPECT_EQ(string_base, "bye_world");
    EXPECT_TRUE(retVal);
}

TEST_F(StringUtilsTest, CheckNotReplacement)
{
    std::string string_base {"hello_world"};
    const auto retVal {Utils::replaceAll(string_base, "nothing_", "bye_")};
    EXPECT_EQ(string_base, "hello_world");
    EXPECT_FALSE(retVal);
}

TEST_F(StringUtilsTest, CheckUnchanged)
{
    std::string string_base {"hello_world"};
    const auto retVal {Utils::replaceAll(string_base, "_", "_")};
    EXPECT_EQ(string_base, "hello_world");
    EXPECT_TRUE(retVal);
}

TEST_F(StringUtilsTest, CheckQuoteEscape)
{
    std::string string_base {"hello'world"};
    const auto retVal {Utils::replaceAll(string_base, "'", "''")};
    EXPECT_EQ(string_base, "hello''world");
    EXPECT_TRUE(retVal);
}

TEST_F(StringUtilsTest, CheckUnquoteEscape)
{
    std::string string_base {"hello''world"};
    const auto retVal {Utils::replaceAll(string_base, "''", "'")};
    EXPECT_EQ(string_base, "hello'world");
    EXPECT_TRUE(retVal);
}

TEST_F(StringUtilsTest, SplitEmptyString)
{
    auto splitTextVector {Utils::split("", '.')};
    EXPECT_EQ(0ull, splitTextVector.size());
}

TEST_F(StringUtilsTest, SplitDelimiterNoCoincidence)
{
    const auto splitTextVector {Utils::split("hello_world", '.')};
    EXPECT_EQ(1ull, splitTextVector.size());
}

TEST_F(StringUtilsTest, SplitDelimiterCoincidence)
{
    const auto splitTextVector {Utils::split("hello.world", '.')};
    EXPECT_EQ(2ull, splitTextVector.size());
    EXPECT_EQ(splitTextVector[0], "hello");
    EXPECT_EQ(splitTextVector[1], "world");
}

TEST_F(StringUtilsTest, SplitDelimiterAtTheBeginningCoincidence)
{
    const auto splitTextVector {Utils::split(".hello.world", '.')};
    EXPECT_EQ(3ull, splitTextVector.size());
    EXPECT_EQ(splitTextVector[0], "");
    EXPECT_EQ(splitTextVector[1], "hello");
    EXPECT_EQ(splitTextVector[2], "world");
}

TEST_F(StringUtilsTest, SplitDelimiterAtTheEndCoincidence)
{
    const auto splitTextVector {Utils::split("hello.world.", '.')};
    EXPECT_EQ(2ull, splitTextVector.size());
    EXPECT_EQ(splitTextVector[0], "hello");
    EXPECT_EQ(splitTextVector[1], "world");
}

TEST_F(StringUtilsTest, SplitIndex)
{
    const auto splitTextVector {Utils::splitIndex("hello.world", '.', 0)};
    EXPECT_EQ(5ull, splitTextVector.size());
    EXPECT_EQ(splitTextVector, "hello");
}

TEST_F(StringUtilsTest, SplitIndexRuntimeError)
{
    EXPECT_THROW(Utils::splitIndex("hello.world", '.', 2), std::runtime_error);
}

TEST_F(StringUtilsTest, CheckFirstReplacement)
{
    std::string string_base {"bye_bye"};
    const auto retVal {Utils::replaceFirst(string_base, "bye", "hello")};
    EXPECT_EQ(string_base, "hello_bye");
    EXPECT_TRUE(retVal);
}

TEST_F(StringUtilsTest, CheckNotFirstReplacement)
{
    std::string string_base {"hello_world"};
    const auto retVal {Utils::replaceFirst(string_base, "nothing_", "bye_")};
    EXPECT_EQ(string_base, "hello_world");
    EXPECT_FALSE(retVal);
}

TEST_F(StringUtilsTest, CheckLastReplacement)
{
    std::string string_base {"bye_bye_bye"};
    const auto retVal1 {Utils::replaceLast(string_base, "bye", "hello")};
    EXPECT_EQ(string_base, "bye_bye_hello");
    string_base = "bye_hello_bye";
    const auto retVal2 = Utils::replaceLast(string_base, "bye", "");
    EXPECT_EQ(string_base, "bye_hello_");
    EXPECT_TRUE(retVal1 && retVal2);
}

TEST_F(StringUtilsTest, CheckNotLastReplacement)
{
    std::string string_base {"hello_world"};
    const auto retVal {Utils::replaceLast(string_base, "nothing_", "bye_")};
    EXPECT_EQ(string_base, "hello_world");
    EXPECT_FALSE(retVal);
}

TEST_F(StringUtilsTest, RightTrim)
{
    EXPECT_EQ("Hello", Utils::rightTrim("Hello"));
    EXPECT_EQ("Hello", Utils::rightTrim("Hello "));
    EXPECT_EQ("Hello", Utils::rightTrim("Hello  "));
    EXPECT_EQ("Hello", Utils::rightTrim("Hello            "));
    EXPECT_EQ(" Hello", Utils::rightTrim(" Hello"));
    EXPECT_EQ("\tHello", Utils::rightTrim("\tHello\t", "\t"));
    EXPECT_EQ(" \t\nHello", Utils::rightTrim(" \t\nHello \t\n ", "\t\n "));
    EXPECT_EQ(" \t\nHello \t\n", Utils::rightTrim(" \t\nHello \t\n "));
    EXPECT_EQ("", Utils::rightTrim(""));
    EXPECT_EQ("", Utils::rightTrim(" "));
    EXPECT_EQ("", Utils::rightTrim("           "));
}

TEST_F(StringUtilsTest, LeftTrim)
{
    EXPECT_EQ("Hello", Utils::leftTrim("Hello"));
    EXPECT_EQ("Hello", Utils::leftTrim(" Hello"));
    EXPECT_EQ("Hello", Utils::leftTrim(" Hello"));
    EXPECT_EQ("Hello", Utils::leftTrim("          Hello"));
    EXPECT_EQ("Hello\t ", Utils::leftTrim(" \tHello\t ", " \t"));
    EXPECT_EQ("Hello\t\n ", Utils::leftTrim(" \t\nHello\t\n ", " \t\n"));
    EXPECT_EQ("\t\nHello\t\n ", Utils::leftTrim(" \t\nHello\t\n "));
    EXPECT_EQ("", Utils::leftTrim(""));
    EXPECT_EQ("", Utils::leftTrim(" "));
    EXPECT_EQ("", Utils::leftTrim("           "));
}

TEST_F(StringUtilsTest, Trim)
{
    EXPECT_EQ("Hello", Utils::trim("Hello"));
    EXPECT_EQ("Hello", Utils::trim(" Hello "));
    EXPECT_EQ("Hello", Utils::trim(" Hello "));
    EXPECT_EQ("Hello", Utils::trim("          Hello      "));
    EXPECT_EQ("Hello", Utils::trim(" \tHello\t ", " \t"));
    EXPECT_EQ("Hello", Utils::trim(" \t\nHello\t\n ", " \t\n"));
    EXPECT_EQ("", Utils::trim(" "));
    EXPECT_EQ("", Utils::trim("   "));
}

TEST_F(StringUtilsTest, ToUpperCase)
{
    EXPECT_EQ("", Utils::toUpperCase(""));
    EXPECT_EQ("HELLO WORLD", Utils::toUpperCase("HeLlO WoRlD"));
    EXPECT_EQ("123", Utils::toUpperCase("123"));
}

TEST_F(StringUtilsTest, ToLowerCase)
{
    EXPECT_EQ("", Utils::toLowerCase(""));
    EXPECT_EQ("hello world", Utils::toLowerCase("HeLlO WoRlD"));
    EXPECT_EQ("123", Utils::toLowerCase("123"));
}

TEST_F(StringUtilsTest, ToSentenceCase)
{
    EXPECT_EQ("", Utils::toSentenceCase(""));
    EXPECT_EQ("H", Utils::toSentenceCase("h"));
    EXPECT_EQ("Hello", Utils::toSentenceCase("hello"));
    EXPECT_EQ("Hello", Utils::toSentenceCase("HELLO"));
    EXPECT_EQ("Hello world", Utils::toSentenceCase("HeLlO WoRlD"));
    EXPECT_EQ("123", Utils::toSentenceCase("123"));
}

TEST_F(StringUtilsTest, StartsWith)
{
    const std::string start {"Package_"};
    const std::string item1 {"Package_6_for_KB4565554~31bf3856ad364e35~amd64~~18362.957.1.3"};
    const std::string item2 {"Package_5_for_KB4569073~31bf3856ad364e35~amd64~~18362.1012.1.1"};
    const std::string item3 {"Microsoft-Windows-IIS-WebServer-AddOn-Package~31bf3856ad364e35~amd64~~10.0.18362.815"};
    const std::string item4 {"Microsoft-Windows-HyperV-OptionalFeature-VirtualMachinePlatform-Package_31bf3856ad364e35~"
                             "amd64~~10.0.18362.1139.mum"};
    EXPECT_TRUE(Utils::startsWith(start, start));
    EXPECT_TRUE(Utils::startsWith(item1, start));
    EXPECT_TRUE(Utils::startsWith(item2, start));
    EXPECT_FALSE(Utils::startsWith("", start));
    EXPECT_FALSE(Utils::startsWith(item3, start));
    EXPECT_FALSE(Utils::startsWith(item4, start));
}

TEST_F(StringUtilsTest, EndsWith)
{
    const std::string end {"_package"};
    const std::string item1 {"KB4565554~31bf3856ad364e35~amd64~~18362.957.1.3_package"};
    const std::string item2 {"KB4569073~31bf3856ad364e35~amd64~~18362.1012.1.1_package"};
    const std::string item3 {"Microsoft-Windows-IIS-WebServer-AddOn-Package~31bf3856ad364e35~amd64~~10.0.18362.815"};
    const std::string item4 {"Microsoft-Windows-HyperV-OptionalFeature-VirtualMachinePlatform-Package_31bf3856ad364e35~"
                             "amd64~~10.0.18362.1139.mum"};
    EXPECT_TRUE(Utils::endsWith(end, end));
    EXPECT_TRUE(Utils::endsWith(item1, end));
    EXPECT_TRUE(Utils::endsWith(item2, end));
    EXPECT_FALSE(Utils::endsWith("", end));
    EXPECT_FALSE(Utils::endsWith(item3, end));
    EXPECT_FALSE(Utils::endsWith(item4, end));
}

TEST_F(StringUtilsTest, SplitDelimiterNullTerminated)
{
    const char buffer[] {'h', 'e', 'l', 'l', 'o', '\0', 'w', 'o', 'r', 'l', 'd', '\0', '\0'};
    const auto tokens {Utils::splitNullTerminatedStrings(buffer)};
    EXPECT_EQ(2ull, tokens.size());
    EXPECT_EQ(tokens[0], "hello");
    EXPECT_EQ(tokens[1], "world");
}

TEST_F(StringUtilsTest, SplitMapKeyValue)
{
    std::string buffer("PRETTY_NAME=\"Ubuntu 22.04.1 LTS\"\n\
NAME=\"Ubuntu\"\n\
VERSION_ID=\"22.04\"\n\
VERSION=\"22.04.1 LTS (Jammy Jellyfish)\"\n\
VERSION_CODENAME=jammy\n\
ID=ubuntu\n\
ID_LIKE=debian\n\
HOME_URL=\"https://www.ubuntu.com/\"\n\
SUPPORT_URL=\"https://help.ubuntu.com/\"\n\
BUG_REPORT_URL=\"https://bugs.launchpad.net/ubuntu/\"\n\
PRIVACY_POLICY_URL=\"https://www.ubuntu.com/legal/terms-and-policies/privacy-policy\"\n\
UBUNTU_CODENAME=jammy\n");
    std::map<std::string, std::string> mapResult;
    Utils::splitMapKeyValue(buffer, '=', mapResult);
    std::map<std::string, std::string>::iterator itMapResult;
    EXPECT_NE(itMapResult = mapResult.find("PRETTY_NAME"), mapResult.end());
    EXPECT_EQ(itMapResult->first, "PRETTY_NAME");
    EXPECT_EQ(itMapResult->second, "Ubuntu 22.04.1 LTS");
    EXPECT_NE(itMapResult = mapResult.find("NAME"), mapResult.end());
    EXPECT_EQ(itMapResult->first, "NAME");
    EXPECT_EQ(itMapResult->second, "Ubuntu");
    EXPECT_NE(itMapResult = mapResult.find("VERSION_ID"), mapResult.end());
    EXPECT_EQ(itMapResult->first, "VERSION_ID");
    EXPECT_EQ(itMapResult->second, "22.04");
    EXPECT_NE(itMapResult = mapResult.find("VERSION"), mapResult.end());
    EXPECT_EQ(itMapResult->first, "VERSION");
    EXPECT_EQ(itMapResult->second, "22.04.1 LTS (Jammy Jellyfish)");
    EXPECT_NE(itMapResult = mapResult.find("VERSION_CODENAME"), mapResult.end());
    EXPECT_EQ(itMapResult->first, "VERSION_CODENAME");
    EXPECT_EQ(itMapResult->second, "jammy");
    EXPECT_NE(itMapResult = mapResult.find("ID"), mapResult.end());
    EXPECT_EQ(itMapResult->first, "ID");
    EXPECT_EQ(itMapResult->second, "ubuntu");
    EXPECT_NE(itMapResult = mapResult.find("ID_LIKE"), mapResult.end());
    EXPECT_EQ(itMapResult->first, "ID_LIKE");
    EXPECT_EQ(itMapResult->second, "debian");
    EXPECT_NE(itMapResult = mapResult.find("HOME_URL"), mapResult.end());
    EXPECT_EQ(itMapResult->first, "HOME_URL");
    EXPECT_EQ(itMapResult->second, "https://www.ubuntu.com/");
    EXPECT_NE(itMapResult = mapResult.find("SUPPORT_URL"), mapResult.end());
    EXPECT_EQ(itMapResult->first, "SUPPORT_URL");
    EXPECT_EQ(itMapResult->second, "https://help.ubuntu.com/");
    EXPECT_NE(itMapResult = mapResult.find("BUG_REPORT_URL"), mapResult.end());
    EXPECT_EQ(itMapResult->first, "BUG_REPORT_URL");
    EXPECT_EQ(itMapResult->second, "https://bugs.launchpad.net/ubuntu/");
    EXPECT_NE(itMapResult = mapResult.find("PRIVACY_POLICY_URL"), mapResult.end());
    EXPECT_EQ(itMapResult->first, "PRIVACY_POLICY_URL");
    EXPECT_EQ(itMapResult->second, "https://www.ubuntu.com/legal/terms-and-policies/privacy-policy");
    EXPECT_NE(itMapResult = mapResult.find("UBUNTU_CODENAME"), mapResult.end());
    EXPECT_EQ(itMapResult->first, "UBUNTU_CODENAME");
    EXPECT_EQ(itMapResult->second, "jammy");
}

TEST_F(StringUtilsTest, CheckMultiReplacement)
{
    std::string string_base {"hello         world"};
    const auto retVal {Utils::trimRepeated(string_base, ' ')};
    EXPECT_EQ(retVal, "hello world");
}

TEST_F(StringUtilsTest, substrOnFirstOccurrenceCorrect)
{
    EXPECT_EQ(Utils::substrOnFirstOccurrence("hello         world", "         "), "hello");
}

TEST_F(StringUtilsTest, substrOnFirstOccurrenceCorrectEmpty)
{
    EXPECT_EQ(Utils::substrOnFirstOccurrence("", " "), "");
}

TEST_F(StringUtilsTest, substrOnFirstOccurrenceNoOccurrences)
{
    EXPECT_EQ(Utils::substrOnFirstOccurrence("hello         world", "bye"), "hello         world");
}

TEST_F(StringUtilsTest, substrOnFirstOccurrenceCorrectEndText)
{
    EXPECT_EQ(Utils::substrOnFirstOccurrence("hello         world", "world"), "hello         ");
}

TEST_F(StringUtilsTest, substrOnFirstOccurrenceCorrectFirstText)
{
    EXPECT_EQ(Utils::substrOnFirstOccurrence("hello         world", "hello"), "");
}

TEST_F(StringUtilsTest, substrOnFirstOccurrenceCorrectEscapeCharacter)
{
    EXPECT_EQ(Utils::substrOnFirstOccurrence("hello\nworld", "\n"), "hello");
}

TEST_F(StringUtilsTest, substrOnFirstOccurrenceCorrectEscapeCharacterEmptyResult)
{
    EXPECT_EQ(Utils::substrOnFirstOccurrence("\n", "\n"), "");
}

TEST_F(StringUtilsTest, splitKeyValueNonEscapedSimple)
{
    std::string stringBase {"hello:world"};
    const auto retVal {Utils::splitKeyValueNonEscapedDelimiter(stringBase, ':', '\\')};
    EXPECT_EQ(retVal.first, "hello");
    EXPECT_EQ(retVal.second, "world");
}

TEST_F(StringUtilsTest, splitKeyValueNonEscapedSimpleEnd)
{
    std::string stringBase {"hello:"};
    const auto retVal {Utils::splitKeyValueNonEscapedDelimiter(stringBase, ':', '\\')};
    EXPECT_EQ(retVal.first, "hello");
    EXPECT_EQ(retVal.second, "");
}

TEST_F(StringUtilsTest, splitKeyValueNonEscapedSimpleDoubleDelimiterEnd)
{
    std::string stringBase {"hello:world:"};
    const auto retVal {Utils::splitKeyValueNonEscapedDelimiter(stringBase, ':', '\\')};
    EXPECT_EQ(retVal.first, "hello");
    EXPECT_EQ(retVal.second, "world:");
}

TEST_F(StringUtilsTest, splitKeyValueNonEscapedSimpleDoubleEnd)
{
    std::string stringBase {"hello::"};
    const auto retVal {Utils::splitKeyValueNonEscapedDelimiter(stringBase, ':', '\\')};
    EXPECT_EQ(retVal.first, "hello");
    EXPECT_EQ(retVal.second, ":");
}

TEST_F(StringUtilsTest, splitKeyValueNonEscapedSimpleEmptyDoubleEnd)
{
    std::string stringBase {"::"};
    const auto retVal {Utils::splitKeyValueNonEscapedDelimiter(stringBase, ':', '\\')};
    EXPECT_EQ(retVal.first, "");
    EXPECT_EQ(retVal.second, ":");
}

TEST_F(StringUtilsTest, splitKeyValueNonEscapedComplex)
{
    std::string stringBase {"he\\:llo:world"};
    const auto retVal {Utils::splitKeyValueNonEscapedDelimiter(stringBase, ':', '\\')};
    EXPECT_EQ(retVal.first, "he\\:llo");
    EXPECT_EQ(retVal.second, "world");
}

TEST_F(StringUtilsTest, splitKeyValueNonEscapedComplexEnd)
{
    std::string stringBase {"he\\:llo:"};
    const auto retVal {Utils::splitKeyValueNonEscapedDelimiter(stringBase, ':', '\\')};
    EXPECT_EQ(retVal.first, "he\\:llo");
    EXPECT_EQ(retVal.second, "");
}

TEST_F(StringUtilsTest, findRegexInStringNotStartWith)
{
    std::string matchedValue;
    const auto valueToCheck {"PREFIX Some random content"};
    const auto regex {std::regex(R"(PREFIX Some random content)")};
    EXPECT_FALSE(Utils::findRegexInString(valueToCheck, matchedValue, regex, 0, "OTHERPREFIX"));
    EXPECT_TRUE(matchedValue.empty());
}

TEST_F(StringUtilsTest, findRegexInStringStartWith)
{
    std::string matchedValue;
    const auto valueToCheck {"PREFIX Some random content"};
    const auto regex {std::regex(R"(PREFIX Some random content)")};
    EXPECT_TRUE(Utils::findRegexInString(valueToCheck, matchedValue, regex, 0, "PREFIX"));
    EXPECT_EQ(matchedValue, valueToCheck);
}

TEST_F(StringUtilsTest, findRegexInStringMatchingRegexWithoutGroup)
{
    std::string matchedValue;
    const auto valueToCheck {"This string should not be extracted"};
    const auto regex {std::regex(R"(^This string should not be extracted$)")};
    EXPECT_TRUE(Utils::findRegexInString(valueToCheck, matchedValue, regex));
    EXPECT_EQ(matchedValue, valueToCheck);
}

TEST_F(StringUtilsTest, findRegexInStringNoExtractingFirstGroup)
{
    std::string matchedValue;
    const auto valueToCheck {"This string should be extracted"};
    const auto regex {std::regex(R"(^This (\S+) should be (\S+)$)")};
    EXPECT_TRUE(Utils::findRegexInString(valueToCheck, matchedValue, regex));
    EXPECT_EQ(matchedValue, valueToCheck);
}

TEST_F(StringUtilsTest, findRegexInStringExtractingFirstGroup)
{
    std::string matchedValue;
    const auto valueToCheck {"This string should be extracted"};
    const auto regex {std::regex(R"(^This (\S+) should be (\S+)$)")};
    EXPECT_TRUE(Utils::findRegexInString(valueToCheck, matchedValue, regex, 1));
    EXPECT_EQ(matchedValue, "string");
}

TEST_F(StringUtilsTest, findRegexInStringExtractingSecondGroup)
{
    std::string matchedValue;
    const auto valueToCheck {"This string should be extracted"};
    const auto regex {std::regex(R"(^This (\S+) should be (\S+)$)")};
    EXPECT_TRUE(Utils::findRegexInString(valueToCheck, matchedValue, regex, 2));
    EXPECT_EQ(matchedValue, "extracted");
}

TEST_F(StringUtilsTest, convertToUTF8NoChanges)
{
    std::string noUnicodeString {"This is a test"};
    Utils::ISO8859ToUTF8(noUnicodeString);
    EXPECT_EQ("This is a test", noUnicodeString);
}

TEST_F(StringUtilsTest, rawUnicodeToUTF8)
{
    std::stringstream fileContent;
    // Set buffer in ISO8859-1
    fileContent << R"(CLASSES=none)"
                   R"(BASEDIR=/opt/csw)"
                   R"(INSTDATE=Jan 09 2023 14:35)"
                   R"(PKGSAV=/var/sadm/pkg/CSWschilybase/save)"
                   R"(PKGINST=CSWschilybase)"
                   R"(PSTAMP=joerg@unstable9x-20130619141117)"
                   R"(EMAIL=joerg@opencsw.org)"
                   R"(HOTLINE=http://www.opencsw.org/bugtrack/)"
                   R"(VENDOR=http://cdrecord.berlios.de/old/private/  packaged for CSW by J)"
                << "\xF6"
                << R"(rg Schilling)"
                   R"(CATEGORY=application)"
                   R"(NAME=schilybase - A collection of common files from J. Schilling)"
                   R"(PKG=CSWschilybase)"
                   R"(VERSION=1.01,REV=2013.06.19)"
                   R"(ARCH=i386)"
                   R"(OAMBASE=/usr/sadm/sysadm)"
                   R"(PATH=/sbin:/usr/sbin:/usr/bin:/usr/sadm/install/bin)"
                   R"(TZ=localtime)"
                   R"(LANG=C)"
                   R"(LC_ALL=)"
                   R"(LC_MONETARY=)"
                   R"(LC_MESSAGES=)"
                   R"(LC_COLLATE=)"
                   R"(LC_TIME=)"
                   R"(LC_NUMERIC=)"
                   R"(LC_CTYPE=)";

    std::string content;

    while (fileContent.good())
    {
        std::string line;
        std::getline(fileContent, line);
        // Convert 'line' to UTF-8
        Utils::ISO8859ToUTF8(line);

        content += line;
    }

    EXPECT_EQ("CLASSES=none"
              "BASEDIR=/opt/csw"
              "INSTDATE=Jan 09 2023 14:35"
              "PKGSAV=/var/sadm/pkg/CSWschilybase/save"
              "PKGINST=CSWschilybase"
              "PSTAMP=joerg@unstable9x-20130619141117"
              "EMAIL=joerg@opencsw.org"
              "HOTLINE=http://www.opencsw.org/bugtrack/VENDOR=http://cdrecord.berlios.de/old/private/  packaged for CSW"
              " by J\xC3\xB6rg Schilling"
              "CATEGORY=applicationNAME=schilybase - A collection of common files from J. SchillingPKG=CSWschilybase"
              "VERSION=1.01,REV=2013.06.19"
              "ARCH=i386"
              "OAMBASE=/usr/sadm/sysadm"
              "PATH=/sbin:/usr/sbin:/usr/bin:/usr/sadm/install/bin"
              "TZ=localtime"
              "LANG=C"
              "LC_ALL="
              "LC_MONETARY="
              "LC_MESSAGES="
              "LC_COLLATE="
              "LC_TIME="
              "LC_NUMERIC="
              "LC_CTYPE=",
              content);
}

TEST_F(StringUtilsTest, stringIsNumberFalse1)
{
    EXPECT_FALSE(Utils::isNumber(std::string("random_string")));
    EXPECT_FALSE(Utils::isNumber(std::string_view("random_string")));
}

TEST_F(StringUtilsTest, stringIsNumberFalse2)
{
    EXPECT_FALSE(Utils::isNumber(std::string("r4nd0m_57r1n9")));
    EXPECT_FALSE(Utils::isNumber(std::string_view("r4nd0m_57r1n9")));
}

TEST_F(StringUtilsTest, stringIsNumberFalse3)
{
    EXPECT_FALSE(Utils::isNumber(std::string("")));
    EXPECT_FALSE(Utils::isNumber(std::string_view("")));
}

TEST_F(StringUtilsTest, stringIsNumberTrue)
{
    EXPECT_TRUE(Utils::isNumber(std::string("12345")));
    EXPECT_TRUE(Utils::isNumber(std::string_view("12345")));
}

TEST_F(StringUtilsTest, isMultipartNumeric_SingleInteger)
{
    EXPECT_TRUE(Utils::isMultipartNumeric("151"));
    EXPECT_TRUE(Utils::isMultipartNumeric("0"));
    EXPECT_TRUE(Utils::isMultipartNumeric("1"));
}

TEST_F(StringUtilsTest, isMultipartNumeric_TwoParts)
{
    EXPECT_TRUE(Utils::isMultipartNumeric("151.0"));
    EXPECT_TRUE(Utils::isMultipartNumeric("1.2"));
    EXPECT_TRUE(Utils::isMultipartNumeric("0.0"));
}

TEST_F(StringUtilsTest, isMultipartNumeric_ThreeParts)
{
    EXPECT_TRUE(Utils::isMultipartNumeric("1.2.3"));
    EXPECT_TRUE(Utils::isMultipartNumeric("151.0.0"));
    EXPECT_TRUE(Utils::isMultipartNumeric("0.0.0"));
}

TEST_F(StringUtilsTest, isMultipartNumeric_MultipleParts)
{
    EXPECT_TRUE(Utils::isMultipartNumeric("1.2.3.4"));
    EXPECT_TRUE(Utils::isMultipartNumeric("16.0.35907.0"));
    EXPECT_TRUE(Utils::isMultipartNumeric("1.2.3.4.5.6"));
}

TEST_F(StringUtilsTest, isMultipartNumeric_Empty)
{
    EXPECT_FALSE(Utils::isMultipartNumeric(""));
}

TEST_F(StringUtilsTest, isMultipartNumeric_StartsWithDot)
{
    EXPECT_FALSE(Utils::isMultipartNumeric(".1.2.3"));
    EXPECT_FALSE(Utils::isMultipartNumeric(".0"));
}

TEST_F(StringUtilsTest, isMultipartNumeric_TrailingDot)
{
    EXPECT_FALSE(Utils::isMultipartNumeric("1.2.3."));
    EXPECT_FALSE(Utils::isMultipartNumeric("151.0."));
}

TEST_F(StringUtilsTest, isMultipartNumeric_AlphaChars)
{
    EXPECT_FALSE(Utils::isMultipartNumeric("1.0b2"));
    EXPECT_FALSE(Utils::isMultipartNumeric("1.0alpha"));
    EXPECT_FALSE(Utils::isMultipartNumeric("abc"));
    EXPECT_FALSE(Utils::isMultipartNumeric("1.2.3a"));
}

TEST_F(StringUtilsTest, isMultipartNumeric_EpochAndRevision)
{
    EXPECT_FALSE(Utils::isMultipartNumeric("1:151.0-1"));
    EXPECT_FALSE(Utils::isMultipartNumeric("2:1.0"));
}

TEST_F(StringUtilsTest, isMultipartNumeric_SpecialChars)
{
    EXPECT_FALSE(Utils::isMultipartNumeric("1.0+dfsg"));
    EXPECT_FALSE(Utils::isMultipartNumeric("1.0~beta"));
    EXPECT_FALSE(Utils::isMultipartNumeric("1.0-1"));
    EXPECT_FALSE(Utils::isMultipartNumeric("1.0_2"));
}

TEST_F(StringUtilsTest, isMultipartNumeric_StartsWithAlpha)
{
    EXPECT_FALSE(Utils::isMultipartNumeric("v1.2.3"));
    EXPECT_FALSE(Utils::isMultipartNumeric("r151"));
}

TEST_F(StringUtilsTest, isMultipartNumeric_EmptyPart)
{
    EXPECT_FALSE(Utils::isMultipartNumeric("1..2"));
    EXPECT_FALSE(Utils::isMultipartNumeric("157..0"));
}

TEST_F(StringUtilsTest, parseStrToBoolYes)
{
    EXPECT_TRUE(Utils::parseStrToBool("yes"));
}

TEST_F(StringUtilsTest, parseStrToBoolNo)
{
    EXPECT_FALSE(Utils::parseStrToBool("no"));
}

TEST_F(StringUtilsTest, parseStrToBoolSarasa)
{
    EXPECT_THROW(Utils::parseStrToBool("Sarasa"), std::runtime_error);
}

TEST_F(StringUtilsTest, parseStrToTimeEmpty)
{
    EXPECT_EQ(Utils::parseStrToTime("1"), 1);
}

TEST_F(StringUtilsTest, parseStrToTimeOneSec)
{
    EXPECT_EQ(Utils::parseStrToTime("1s"), 1);
}

TEST_F(StringUtilsTest, parseStrToTimeOneMin)
{
    EXPECT_EQ(Utils::parseStrToTime("1m"), 60);
}

TEST_F(StringUtilsTest, parseStrToTimeOneHour)
{
    EXPECT_EQ(Utils::parseStrToTime("1h"), 3600);
}

TEST_F(StringUtilsTest, parseStrToTimeOneDay)
{
    EXPECT_EQ(Utils::parseStrToTime("1d"), 86400);
}

TEST_F(StringUtilsTest, parseStrToTimeOneWeek)
{
    EXPECT_EQ(Utils::parseStrToTime("1w"), 604800);
}

TEST_F(StringUtilsTest, parseStrToTimeOneSarasa)
{
    EXPECT_EQ(Utils::parseStrToTime("1invalid"), -1);
}

/*
 * isAlphaNumericWithSpecialCharacters() tests
 */

/**
 * @brief Validates the string is alphanumeric and contains all of the special characters passed as argument.
 *
 */
TEST_F(StringUtilsTest, IsAlphaNumericWithSpecialCharacters)
{
    const std::string stringBase1 {"random_string"};
    const std::string stringBase2 {"r4nd0mS7r1n6"};
    const std::string stringBase3 {"random-_-string"};
    const std::string stringBase4 {"random*string"};
    const std::string stringBase5;
    EXPECT_TRUE(Utils::isAlphaNumericWithSpecialCharacters(stringBase1, "_"));
    EXPECT_TRUE(Utils::isAlphaNumericWithSpecialCharacters(stringBase1, "__"));
    EXPECT_TRUE(Utils::isAlphaNumericWithSpecialCharacters(stringBase2, ""));
    EXPECT_TRUE(Utils::isAlphaNumericWithSpecialCharacters(stringBase3, "-_"));
    EXPECT_TRUE(Utils::isAlphaNumericWithSpecialCharacters(stringBase4, "*"));
    EXPECT_FALSE(Utils::isAlphaNumericWithSpecialCharacters(stringBase5, "-_*"));
}

TEST_F(StringUtilsTest, padString)
{
    EXPECT_EQ(Utils::padString("test", '0', 10), "000000test");
    EXPECT_EQ(Utils::padString("test", '0', 2), "test");
    EXPECT_EQ(Utils::padString("test", '0', 4), "test");
    EXPECT_EQ(Utils::padString("", '0', 4), "0000");
}

TEST_F(StringUtilsTest, haveUpperCaseCharacters)
{
    EXPECT_TRUE(Utils::haveUpperCaseCharacters("Test"));
    EXPECT_FALSE(Utils::haveUpperCaseCharacters("test"));
    EXPECT_FALSE(Utils::haveUpperCaseCharacters(""));
}

TEST_F(StringUtilsTest, splitToNumbers)
{
    auto ret = Utils::splitToNumbers("1.2.3.4.5.6.7.8.9.0", '.');
    EXPECT_EQ(ret.size(), 10);
    EXPECT_EQ(ret[0], 1);
    EXPECT_EQ(ret[1], 2);
    EXPECT_EQ(ret[2], 3);
    EXPECT_EQ(ret[3], 4);
    EXPECT_EQ(ret[4], 5);
    EXPECT_EQ(ret[5], 6);
    EXPECT_EQ(ret[6], 7);
    EXPECT_EQ(ret[7], 8);
    EXPECT_EQ(ret[8], 9);
    EXPECT_EQ(ret[9], 0);

    ret = Utils::splitToNumbers("1", '.');
    EXPECT_EQ(ret.size(), 1);
    EXPECT_EQ(ret[0], 1);

    EXPECT_ANY_THROW({ ret = Utils::splitToNumbers("aaaa", '.'); });

    ret = Utils::splitToNumbers("", '.');
    EXPECT_EQ(ret.size(), 0);

    EXPECT_ANY_THROW({ ret = Utils::splitToNumbers("a.a.a", '.'); });

    EXPECT_ANY_THROW({ ret = Utils::splitToNumbers("1.1.1", ' '); });
}

#if __cplusplus >= 201703L

TEST_F(StringUtilsTest, SplitEmptyStringSV)
{
    auto splitTextVector {Utils::splitView(""sv, '.')};
    EXPECT_EQ(1ull, splitTextVector.size());
    EXPECT_EQ(splitTextVector[0], "");
}

TEST_F(StringUtilsTest, SplitDelimiterNoCoincidenceSV)
{
    const auto splitTextVector {Utils::splitView("hello_world"sv, '.')};
    EXPECT_EQ(1ull, splitTextVector.size());
}

TEST_F(StringUtilsTest, SplitDelimiterCoincidenceSV)
{
    const auto splitTextVector {Utils::splitView("hello.world"sv, '.')};
    EXPECT_EQ(2ull, splitTextVector.size());
    EXPECT_EQ(splitTextVector[0], "hello");
    EXPECT_EQ(splitTextVector[1], "world");
}

TEST_F(StringUtilsTest, SplitDelimiterAtTheBeginningCoincidenceSV)
{
    const auto splitTextVector {Utils::splitView(".hello.world"sv, '.')};
    EXPECT_EQ(3ull, splitTextVector.size());
    EXPECT_EQ(splitTextVector[0], "");
    EXPECT_EQ(splitTextVector[1], "hello");
    EXPECT_EQ(splitTextVector[2], "world");
}

TEST_F(StringUtilsTest, SplitDelimiterAtTheEndCoincidenceSV)
{
    const auto splitTextVector {Utils::splitView("hello.world."sv, '.')};
    EXPECT_EQ(3ull, splitTextVector.size());
    EXPECT_EQ(splitTextVector[0], "hello");
    EXPECT_EQ(splitTextVector[1], "world");
    EXPECT_EQ(splitTextVector[2], "");
}

TEST_F(StringUtilsTest, StartsWithSV)
{
    const std::string_view start {"Package_"};
    const std::string_view item1 {"Package_6_for_KB4565554~31bf3856ad364e35~amd64~~18362.957.1.3"};
    const std::string_view item2 {"Package_5_for_KB4569073~31bf3856ad364e35~amd64~~18362.1012.1.1"};
    const std::string_view item3 {
        "Microsoft-Windows-IIS-WebServer-AddOn-Package~31bf3856ad364e35~amd64~~10.0.18362.815"};
    const std::string_view item4 {
        "Microsoft-Windows-HyperV-OptionalFeature-VirtualMachinePlatform-Package_31bf3856ad364e35~"
        "amd64~~10.0.18362.1139.mum"};
    EXPECT_TRUE(Utils::startsWith(start, start));
    EXPECT_TRUE(Utils::startsWith(item1, start));
    EXPECT_TRUE(Utils::startsWith(item2, start));
    EXPECT_FALSE(Utils::startsWith(""sv, start));
    EXPECT_FALSE(Utils::startsWith(item3, start));
    EXPECT_FALSE(Utils::startsWith(item4, start));
}

TEST_F(StringUtilsTest, CheckFirstReplacementSV)
{
    std::string string_base {"bye_bye"};
    const auto retVal {Utils::replaceFirstView(string_base, "bye"sv, "hello"sv)};
    EXPECT_EQ(string_base, "hello_bye");
    EXPECT_TRUE(retVal);
}

TEST_F(StringUtilsTest, CheckNotFirstReplacementSV)
{
    std::string string_base {"hello_world"};
    const auto retVal {Utils::replaceFirstView(string_base, "nothing_"sv, "bye_"sv)};
    EXPECT_EQ(string_base, "hello_world");
    EXPECT_FALSE(retVal);
}

TEST_F(StringUtilsTest, ToLowerCaseSV)
{
    EXPECT_EQ("", Utils::toLowerCaseView(""sv));
    EXPECT_EQ("hello world", Utils::toLowerCaseView("HeLlO WoRlD"sv));
    EXPECT_EQ("123", Utils::toLowerCaseView("123"sv));
}

TEST_F(StringUtilsTest, Join)
{
    EXPECT_EQ("", Utils::join(std::vector<std::string> {}, ","));
    EXPECT_EQ("a", Utils::join(std::vector<std::string> {"a"}, ","));
    EXPECT_EQ("a,b,c", Utils::join(std::vector<std::string> {"a", "b", "c"}, ","));
    EXPECT_EQ("a, b", Utils::join(std::vector<std::string> {"a", "b"}, ", "));
    EXPECT_EQ("b,", Utils::join(std::vector<std::string> {"", "b", ""}, ","));
}

#endif
