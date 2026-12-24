// SPDX-License-Identifier: AGPL-3.0-or-later
#include <gtest/gtest.h>

#include <string>
#include <utility>
#include <vector>

#include "address_space_cap.hpp"
#include "hlp_test.hpp"

auto constexpr NAME = "kvmapParser";
static const std::string TARGET = "/TargetField";

namespace
{

// Key of `segments` names k0..k{segments-1} joined by `sep`. The parser writes it under "/<key>", so with sep '.'
// (value branch) or '/' the written path has `segments` tokens.
std::string deepKey(std::size_t segments, char sep)
{
    std::string key;
    for (std::size_t i = 0; i < segments; ++i)
    {
        if (i > 0)
        {
            key += sep;
        }
        key += fmt::format("k{}", i);
    }
    return key;
}

} // namespace

INSTANTIATE_TEST_SUITE_P(
    KvBuild,
    HlpBuildTest,
    ::testing::Values(BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"0"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"0", "1"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"0", "1", "2"}}),
                      BuildT(SUCCESS, getKVParser, {NAME, TARGET, {}, {"0", "1", "2", "4"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"0", "1", "2", "4", "5"}}),
                      BuildT(SUCCESS, getKVParser, {NAME, TARGET, {}, {"00", "1", "2", "4"}}),
                      BuildT(SUCCESS, getKVParser, {NAME, TARGET, {}, {"0", "11", "2", "4"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"0", "1", "22", "4"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"0", "1", "2", "44"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"", "1", "2", "4"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"0", "", "2", "4"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"0", "1", "", "4"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"0", "1", "2", ""}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"=", "=", "\"", "\\"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"::=", "::=", "\"", "\\"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {" || ", " || ", "\"", "\\"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"\\", " ", "\"", "\\"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"=", " ", "\"", "="}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {":@", ",", "\"", "@"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"=", "@=", "\"", "@"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"=", "@", "\"", "@"}}),
                      BuildT(SUCCESS, getKVParser, {NAME, TARGET, {}, {"=", ";@", "\"", "@"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"\\=", " ", "\"", "\\"}}),
                      BuildT(FAILURE, getKVParser, {NAME, TARGET, {}, {"@,", ",", "\"", "@"}}),
                      BuildT(SUCCESS, getKVParser, {NAME, TARGET, {}, {":@:", ",", "\"", "@"}}),
                      BuildT(SUCCESS, getKVParser, {NAME, TARGET, {}, {"=", " ", "'", "\\"}})));

INSTANTIATE_TEST_SUITE_P(
    KvParse,
    HlpParseTest,
    ::testing::Values(

        ParseT(SUCCESS,
               R"(f1=v1 f2=v2 f3=v3)",
               j(fmt::format(R"({{"{}":{{"f1":"v1","f2":"v2","f3":"v3"}}}})", TARGET.substr(1))),
               17,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(f1=v1 f2=v2 f3=v3###)",
               j(fmt::format(R"({{"{}":{{"f1":"v1","f2":"v2","f3":"v3###"}}}})", TARGET.substr(1))),
               20,
               getKVParser,
               {NAME, TARGET, {"###"}, {"=", " ", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(key1=Value1 Key2=Value2-dummy)",
               j(fmt::format(R"({{"{}":{{"key1":"Value1","Key2":"Value2-dummy"}}}})", TARGET.substr(1))),
               29,
               getKVParser,
               {NAME, TARGET, {"-dummy"}, {"=", " ", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(key1=Value1 Key2=)",
               j(fmt::format(R"({{"{}":{{"key1":"Value1","Key2":null}}}})", TARGET.substr(1))),
               17,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(key1=Value1 Key2)",
               j(fmt::format(R"({{"{}":{{"key1":"Value1"}}}})", TARGET.substr(1))),
               12,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(key1=Value1 =Value2)",
               j(fmt::format(R"({{"{}":{{"key1":"Value1"}}}})", TARGET.substr(1))),
               12,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        ParseT(FAILURE, R"(=Value1 =Value2)", {}, 0, getKVParser, {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),
        // should we support multi chars sep or delim?
        // TestCase {R"(key1: Value1 Key2: Value2 hi!)", true, {}, Options {":", "", "'", "\\"},
        // fn(R"({"key1":"Value1","Key2":"Value2"})"), 19},

        ParseT(FAILURE, R"(keyX=valueX)", {}, 0, getKVParser, {NAME, TARGET, {}, {":", ",", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(keyX=valueX)",
               j(fmt::format(R"({{"{}":{{"keyX":"valueX"}}}})", TARGET.substr(1))),
               11,
               getKVParser,
               {NAME, TARGET, {}, {"=", ",", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(keyX|valueX)",
               j(fmt::format(R"({{"{}":{{"keyX":"valueX"}}}})", TARGET.substr(1))),
               11,
               getKVParser,
               {NAME, TARGET, {}, {"|", ",", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(keyX:"valueX;";)",
               j(fmt::format(R"({{"{}":{{"keyX":"valueX;"}}}})", TARGET.substr(1))),
               15,
               getKVParser,
               {NAME, TARGET, {}, {":", ";", "\"", "\\"}}),

        ParseT(SUCCESS,
               R"(key1= key2="" key3=)",
               j(fmt::format(R"({{"{}":{{"key1":null,"key2":null,"key3":null}}}})", TARGET.substr(1))),
               19,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),

        ParseT(FAILURE, R"(: ;)", {}, 0, getKVParser, {NAME, TARGET, {}, {":", " ", "'", "\\"}}),

        ParseT(FAILURE, R"(key:'hi!)", {}, 4, getKVParser, {NAME, TARGET, {}, {":", " ", "'", "\\"}}),

        ParseT(FAILURE, R"(: valueX;)", {}, 0, getKVParser, {NAME, TARGET, {}, {":", " ", "'", "\\"}}),

        ParseT(FAILURE, R"(: valueX)", {}, 0, getKVParser, {NAME, TARGET, {}, {":", " ", "'", "\\"}}),

        ParseT(FAILURE, R"(:valueX)", {}, 0, getKVParser, {NAME, TARGET, {}, {":", " ", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(key1:value1,:value2)",
               j(fmt::format(R"({{"{}":{{"key1":"value1"}}}})", TARGET.substr(1))),
               12,
               getKVParser,
               {NAME, TARGET, {}, {":", ",", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(key1:value1,key2:value2,:value3)",
               j(fmt::format(R"({{"{}":{{"key1":"value1","key2":"value2"}}}})", TARGET.substr(1))),
               24,
               getKVParser,
               {NAME, TARGET, {}, {":", ",", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(key1:value1,key2:value2,value3)",
               j(fmt::format(R"({{"{}":{{"key1":"value1","key2":"value2"}}}})", TARGET.substr(1))),
               24,
               getKVParser,
               {NAME, TARGET, {}, {":", ",", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(key1:value1,key2:value2,:)",
               j(fmt::format(R"({{"{}":{{"key1":"value1","key2":"value2"}}}})", TARGET.substr(1))),
               24,
               getKVParser,
               {NAME, TARGET, {}, {":", ",", "'", "\\"}}),

        ParseT(SUCCESS,
               R"("key1":"value\"1",key2:value2)",
               j(fmt::format(R"({{"{}":{{"key1":"value\"1","key2":"value2"}}}})", TARGET.substr(1))),
               29,
               getKVParser,
               {NAME, TARGET, {}, {":", ",", "\"", "\\"}}),

        ParseT(SUCCESS,
               R"("key1":"value1,notkey2:notvalue2","key2":"value2")",
               j(fmt::format(R"({{"{}":{{"key1":"value1,notkey2:notvalue2","key2":"value2"}}}})", TARGET.substr(1))),
               49,
               getKVParser,
               {NAME, TARGET, {}, {":", ",", "\"", "\\"}}),

        ParseT(SUCCESS,
               R"("key1":"\"value1\"","key2":"value2")",
               j(fmt::format(R"({{"{}":{{"key1":"\"value1\"","key2":"value2"}}}})", TARGET.substr(1))),
               35,
               getKVParser,
               {NAME, TARGET, {}, {":", ",", "\"", "\\"}}),

        ParseT(
            SUCCESS,
            R"(pid=6969 subj=system_u:system_r:virtd_t:s0-s0:c0.c1023 msg='virt=kvm vm=\"rhel-work3\" uuid=650c2a3b-2a7d-a7bd-bbc7-aa0069007bbf vm-ctx=system_u:system_r:svirt_t:s0:c424,c957 exe="/usr/sbin/someexe" terminal=? res=success')",
            j(fmt::format(
                R"({{"{}":{{"pid":"6969","subj":"system_u:system_r:virtd_t:s0-s0:c0.c1023","msg":"virt=kvm vm=\\\"rhel-work3\\\" uuid=650c2a3b-2a7d-a7bd-bbc7-aa0069007bbf vm-ctx=system_u:system_r:svirt_t:s0:c424,c957 exe=\"/usr/sbin/someexe\" terminal=? res=success"}}}})",
                TARGET.substr(1))),
            222,
            getKVParser,
            {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        ParseT(
            SUCCESS,
            R"(virt=kvm vm=\"rhel-work3\" uuid=650c2a3b-2a7d-a7bd-bbc7-aa0069007bbf vm-ctx=system_u:system_r:svirt_t:s0:c424,c957 exe="/usr/sbin/someexe" terminal=? res=success)",
            j(fmt::format(
                R"({{"{}":{{"virt":"kvm","vm":"\\\"rhel-work3\\\"","uuid":"650c2a3b-2a7d-a7bd-bbc7-aa0069007bbf","vm-ctx":"system_u:system_r:svirt_t:s0:c424,c957","exe":"\"/usr/sbin/someexe\"","terminal":"?","res":"success"}}}})",
                TARGET.substr(1))),
            161,
            getKVParser,
            {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        ParseT(
            SUCCESS,
            "pure_letters=abcdefghijklmnopqrstuvwxyz integer=1234567890 double=12345.67890 mixed_string_a=1234abcde "
            "mixed_string_b=1234.567890abcde",
            j(fmt::format(
                R"({{"{}":{{"pure_letters":"abcdefghijklmnopqrstuvwxyz","integer":"1234567890","double":"12345.67890","mixed_string_a":"1234abcde","mixed_string_b":"1234.567890abcde"}}}})",
                TARGET.substr(1))),
            134,
            getKVParser,
            {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(key1=value1 key2=value2 key3="")",
               j(fmt::format(R"({{"{}":{{"key1":"value1","key2":"value2","key3":null}}}})", TARGET.substr(1))),
               31,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "'"}}),

        ParseT(SUCCESS,
               R"(key1=value1 key2="" key3=value3)",
               j(fmt::format(R"({{"{}":{{"key1":"value1","key2":null,"key3":"value3"}}}})", TARGET.substr(1))),
               31,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "'"}}),

        ParseT(SUCCESS,
               R"(key1=value1 key2=value2 key3=)",
               j(fmt::format(R"({{"{}":{{"key1":"value1","key2":"value2","key3":null}}}})", TARGET.substr(1))),
               29,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "'"}}),

        ParseT(SUCCESS,
               R"(key1=value1 key2= key3=value3)",
               j(fmt::format(R"({{"{}":{{"key1":"value1","key2":null,"key3":"value3"}}}})", TARGET.substr(1))),
               29,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "'"}}),

        ParseT(SUCCESS,
               R"(key1="value1" key2="123")",
               j(fmt::format(R"({{"{}":{{"key1":"value1","key2":"123"}}}})", TARGET.substr(1))),
               24,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "'"}}),

        ParseT(SUCCESS,
               R"(key1="123" key2=456)",
               j(fmt::format(R"({{"{}": {{"key1":"123","key2":"456"}}}})", TARGET.substr(1))),
               19,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "'"}}),

        ParseT(SUCCESS,
               R"(L=New York City, O=Acme U.S.A., INC., CN=update.acme.com)",
               j(fmt::format(R"({{"{}": {{"L":"New York City"," O":"Acme U.S.A."}}}})", TARGET.substr(1))),
               31,
               getKVParser,
               {NAME, TARGET, {}, {"=", ",", "'", "\\"}}),

        ParseT(SUCCESS,
               R"(key1='value=1',key2=value''2,key3='value,3',key4='value=,''4')",
               j(fmt::format(R"({{"{}": {{"key1":"value=1","key2":"value'2","key3":"value,3","key4":"value=,'4"}}}})",
                             TARGET.substr(1))),
               61,
               getKVParser,
               {NAME, TARGET, {}, {"=", ",", "'", "'"}}),

        ParseT(SUCCESS,
               R"(k1::=v1 k2::=v2)",
               j(fmt::format(R"({{"{}":{{"k1":"v1","k2":"v2"}}}})", TARGET.substr(1))),
               15,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " ", "\"", "\\"}}),

        // Single-character separator ("=") with multi-character delimiter (" || "); parses k1=v1 and k2=v2.
        ParseT(SUCCESS,
               R"(k1=v1 || k2=v2)",
               j(fmt::format(R"({{"{}":{{"k1":"v1","k2":"v2"}}}})", TARGET.substr(1))),
               14,
               getKVParser,
               {NAME, TARGET, {}, {"=", " || ", "\"", "\\"}}),

        // Both tokens multi-character: sep="::=", delim=" || "; two pairs parsed correctly.
        ParseT(SUCCESS,
               R"(k1::=v1 || k2::=v2)",
               j(fmt::format(R"({{"{}":{{"k1":"v1","k2":"v2"}}}})", TARGET.substr(1))),
               18,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\\"}}),

        // Escaped delimiter inside the value (\ || ) must not split; k1's value is "v\ || x".
        ParseT(SUCCESS,
               R"(k1::=v\ || x || k2::=v2)",
               j(fmt::format(R"({{"{}":{{"k1":"v || x","k2":"v2"}}}})", TARGET.substr(1))),
               23,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\\"}}),

        // Escaped separator inside the value (\::=) must not split key/value; a's value is "x\::=y".
        ParseT(SUCCESS,
               R"(a::=x\::=y || b::=q)",
               j(fmt::format(R"({{"{}":{{"a":"x::=y","b":"q"}}}})", TARGET.substr(1))),
               19,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\\"}}),

        // Delimiter inside a quoted value ("x || y") must not split; only outer quotes are stripped.
        ParseT(SUCCESS,
               R"(a::="x || y" || b::=c)",
               j(fmt::format(R"({{"{}":{{"a":"x || y","b":"c"}}}})", TARGET.substr(1))),
               21,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\\"}}),

        // Separator inside a quoted value ("p::=q") must not split; only outer quotes are stripped.
        ParseT(SUCCESS,
               R"(a::="p::=q" || b::=c)",
               j(fmt::format(R"({{"{}":{{"a":"p::=q","b":"c"}}}})", TARGET.substr(1))),
               20,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\\"}}),

        // quote==esc case (double-quote escaping): "x""y" becomes x"y; works with multi-character tokens.
        ParseT(SUCCESS,
               R"("a""b"::="x""y" || c::=d)",
               j(fmt::format(R"({{"{}":{{"a\"\"b":"x\"y","c":"d"}}}})", TARGET.substr(1))),
               24,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\""}}),

        // Quoted key containing spaces and the delimiter text; should parse as a single key.
        ParseT(SUCCESS,
               R"("k 1 || k"::=v1 || k2::=v2)",
               j(fmt::format(R"({{"{}":{{"k 1 || k":"v1","k2":"v2"}}}})", TARGET.substr(1))),
               26,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\\"}}),

        // Quoted key containing the separator text; must not split on "::=" inside quotes.
        ParseT(SUCCESS,
               R"("a::=b"::=v || c::=d)",
               j(fmt::format(R"({{"{}":{{"a::=b":"v","c":"d"}}}})", TARGET.substr(1))),
               20,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\\"}}),

        // Key with an escaped quote inside the quoted key; inner quote should be preserved.
        ParseT(SUCCESS,
               R"("k\"1"::=v || b::=c)",
               j(fmt::format(R"({{"{}":{{"k\\\"1":"v","b":"c"}}}})", TARGET.substr(1))), // <= note the double backslash
               19,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\\"}}),

        // Value with an escaped quote inside quotes; inner quote should be preserved.
        ParseT(SUCCESS,
               R"(a::="x\"y" || b::=c)",
               j(fmt::format(R"({{"{}":{{"a":"x\"y","b":"c"}}}})", TARGET.substr(1))),
               19,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\\"}}),

        // quote==esc (double-quote escaping) in the key: "a""b" stays as two quotes in the key.
        // "a""b" -> a"b ; "x""y" -> x"y
        ParseT(SUCCESS,
               R"("a""b"::="x""y" || c::=d)",
               j(fmt::format(R"({{"{}":{{"a\"\"b":"x\"y","c":"d"}}}})", TARGET.substr(1))), // <= two \" inside the key
               24,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\""}}),

        // Empty quoted value should be treated as null (with multi-character tokens).
        ParseT(SUCCESS,
               R"(a::="" || b::=c)",
               j(fmt::format(R"({{"{}":{{"a":null,"b":"c"}}}})", TARGET.substr(1))),
               15,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\\"}}),

        // Dots in the key nest the value, also when the value is empty.
        ParseT(SUCCESS,
               R"(a.b.c=v d.e=)",
               j(fmt::format(R"({{"{}":{{"a":{{"b":{{"c":"v"}}}},"d":{{"e":null}}}}}})", TARGET.substr(1))),
               12,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        // The pointer escape ~1 stays inside one token.
        ParseT(SUCCESS,
               R"(a~1b.c=v)",
               j(fmt::format(R"({{"{}":{{"a/b":{{"c":"v"}}}}}})", TARGET.substr(1))),
               8,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        // The pointer escape ~0 is a literal '~'.
        ParseT(SUCCESS,
               R"(a~0b=v)",
               j(fmt::format(R"({{"{}":{{"a~b":"v"}}}})", TARGET.substr(1))),
               6,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        // A '~' followed by anything but '0' or '1' is not a valid JSON Pointer: the parse fails, nothing throws.
        ParseT(FAILURE, R"(a~2=1 b=2)", {}, 9, getKVParser, {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),
        ParseT(FAILURE, R"(b=2 a~2=1)", {}, 9, getKVParser, {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),
        ParseT(FAILURE, R"(a~=1)", {}, 4, getKVParser, {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),
        ParseT(FAILURE, R"(a~2=)", {}, 4, getKVParser, {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),
        ParseT(FAILURE, R"(a~.b=1)", {}, 6, getKVParser, {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        // Depth limit: a key with 256 dots and a value is written to a path of 257 tokens.
        ParseT(FAILURE,
               deepKey(257, '.') + "=v",
               {},
               deepKey(257, '.').size() + 2,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        // Literal '/' in the key are tokens too: 256 of them reach 257 tokens.
        ParseT(FAILURE,
               deepKey(257, '/') + "=v",
               {},
               deepKey(257, '/').size() + 2,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        // An empty value converts the key too, and its path of 257 '/' exceeds the limit.
        ParseT(FAILURE,
               deepKey(257, '/') + "=",
               {},
               deepKey(257, '/').size() + 1,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "'", "\\"}}),

        // An escape character before anything but the quote, the escape, the separator or the delimiter is data.
        ParseT(SUCCESS,
               R"(a=x\y b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x\\y","b":"z"}}}})", TARGET.substr(1))),
               9,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a="x\"y" b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x\"y","b":"z"}}}})", TARGET.substr(1))),
               12,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),

        // An escaped escape character is one escape character and does not escape what follows it.
        ParseT(SUCCESS,
               R"(a=x\\ b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x\\","b":"z"}}}})", TARGET.substr(1))),
               9,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a="x\\" b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x\\","b":"z"}}}})", TARGET.substr(1))),
               11,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a="C:\\Windows\\" b=z)",
               j(fmt::format(R"({{"{}":{{"a":"C:\\Windows\\","b":"z"}}}})", TARGET.substr(1))),
               21,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),

        // Runs of escape characters before the delimiter: an odd run escapes it, an even run does not.
        ParseT(SUCCESS,
               R"(a=x\ b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x b=z"}}}})", TARGET.substr(1))),
               8,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a=x\\\ b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x\\ b=z"}}}})", TARGET.substr(1))),
               10,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a=x\\\\ b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x\\\\","b":"z"}}}})", TARGET.substr(1))),
               11,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),

        // Runs of escape characters before the closing quote of a value.
        ParseT(FAILURE, R"(a="x\" b=z)", {}, 2, getKVParser, {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(FAILURE, R"(a="x\\\" b=z)", {}, 2, getKVParser, {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a="x\\\\" b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x\\\\","b":"z"}}}})", TARGET.substr(1))),
               13,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),

        // A delimiter that contains the escape character: the escape character before the closing quote belongs
        // to an escaped delimiter, so the quote closes the value and the outer quotes are removed.
        ParseT(SUCCESS,
               R"(a="x\;\")",
               j(fmt::format(R"({{"{}":{{"a":"x;\\"}}}})", TARGET.substr(1))),
               8,
               getKVParser,
               {NAME, TARGET, {}, {"=", ";\\", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a="x\;\";\b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x;\\","b":"z"}}}})", TARGET.substr(1))),
               13,
               getKVParser,
               {NAME, TARGET, {}, {"=", ";\\", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a="x\\";\b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x\\","b":"z"}}}})", TARGET.substr(1))),
               12,
               getKVParser,
               {NAME, TARGET, {}, {"=", ";\\", "\"", "\\"}}),

        // Other escape characters: an escaped escape character before the delimiter and before the closing quote.
        ParseT(SUCCESS,
               R"(a=x~~ b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x~","b":"z"}}}})", TARGET.substr(1))),
               9,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "~"}}),
        ParseT(SUCCESS,
               R"(a="x~~" b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x~","b":"z"}}}})", TARGET.substr(1))),
               11,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "~"}}),
        ParseT(SUCCESS,
               R"(a=x|| b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x|","b":"z"}}}})", TARGET.substr(1))),
               9,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "|"}}),
        ParseT(SUCCESS,
               R"(a="x||" b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x|","b":"z"}}}})", TARGET.substr(1))),
               11,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "|"}}),

        // Runs of escape characters before the separator. The key is stored as written.
        ParseT(FAILURE, R"(k\=v)", {}, 0, getKVParser, {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(k\\=v)",
               j(fmt::format(R"({{"{}":{{"k\\\\":"v"}}}})", TARGET.substr(1))),
               5,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(FAILURE, R"(k\\\=v)", {}, 0, getKVParser, {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        // A quoted key that ends with an escaped escape character: the quote closes, the outer quotes are removed
        // and both escape characters are kept.
        ParseT(SUCCESS,
               R"("k\\"=v)",
               j(fmt::format(R"({{"{}":{{"k\\\\":"v"}}}})", TARGET.substr(1))),
               7,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(k\\\\=v)",
               j(fmt::format(R"({{"{}":{{"k\\\\\\\\":"v"}}}})", TARGET.substr(1))),
               7,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),

        // The separator inside a value.
        ParseT(SUCCESS,
               R"(a=x\=y b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x=y","b":"z"}}}})", TARGET.substr(1))),
               10,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a=x\\=y b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x\\=y","b":"z"}}}})", TARGET.substr(1))),
               11,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),

        // The outcome of one escape character does not depend on the others in the value.
        ParseT(SUCCESS,
               R"(a=x\y\,z,b=1)",
               j(fmt::format(R"({{"{}":{{"a":"x\\y,z","b":"1"}}}})", TARGET.substr(1))),
               12,
               getKVParser,
               {NAME, TARGET, {}, {"=", ",", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a=C:\Windows\\x b=z)",
               j(fmt::format(R"({{"{}":{{"a":"C:\\Windows\\x","b":"z"}}}})", TARGET.substr(1))),
               19,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a="x\ y" b=z)",
               j(fmt::format(R"({{"{}":{{"a":"x y","b":"z"}}}})", TARGET.substr(1))),
               12,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),

        // Escape characters at the end of the input.
        ParseT(SUCCESS,
               R"(a=x\)",
               j(fmt::format(R"({{"{}":{{"a":"x\\"}}}})", TARGET.substr(1))),
               4,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a=\\)",
               j(fmt::format(R"({{"{}":{{"a":"\\"}}}})", TARGET.substr(1))),
               4,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\\"}}),

        // Multi-character separator and delimiter.
        ParseT(SUCCESS,
               R"(a::=x\\ || b::=y)",
               j(fmt::format(R"({{"{}":{{"a":"x\\","b":"y"}}}})", TARGET.substr(1))),
               16,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\\"}}),
        ParseT(SUCCESS,
               R"(a::=x\ || b::=y)",
               j(fmt::format(R"({{"{}":{{"a":"x || b::=y"}}}})", TARGET.substr(1))),
               15,
               getKVParser,
               {NAME, TARGET, {}, {"::=", " || ", "\"", "\\"}}),

        // When the quote is also the escape character, a backslash is plain data.
        ParseT(SUCCESS,
               R"(a="x""y" b="z\")",
               j(fmt::format(R"({{"{}":{{"a":"x\"y","b":"z\\"}}}})", TARGET.substr(1))),
               15,
               getKVParser,
               {NAME, TARGET, {}, {"=", " ", "\"", "\""}})

            ));

namespace
{

hlp::parser::Parser depthParser()
{
    return getKVParser({NAME, TARGET, {}, {"=", " ", "'", "\\"}});
}

// Parses `input` and maps it into `event`, asserting that both phases succeed.
void mapInto(const std::string& input, json::Json& event)
{
    auto result = depthParser()(input);
    ASSERT_TRUE(result.success()) << result.trace();
    ASSERT_TRUE(result.hasValue());
    auto mapper = result.value().semParser(result.value().parsed, true);
    ASSERT_TRUE(std::holds_alternative<hlp::parser::Mapper>(mapper)) << std::get<base::Error>(mapper).message;
    event.setObject();
    std::get<hlp::parser::Mapper>(mapper)(event);
}

} // namespace

TEST(KvParserDepth, MaxDepthMaps)
{
    // 255 dots: 256 tokens, mapped nested
    {
        json::Json event;
        ASSERT_NO_FATAL_FAILURE(mapInto(deepKey(256, '.') + "=v", event));
        EXPECT_TRUE(event.equalsString(TARGET + "/" + deepKey(256, '/'), "v"));
    }

    // The escape ~1 does not add a token: 256 tokens, the first one is "a/b"
    {
        json::Json event;
        ASSERT_NO_FATAL_FAILURE(mapInto("a~1b." + deepKey(255, '.') + "=v", event));
        EXPECT_TRUE(event.equalsString(TARGET + "/a~1b/" + deepKey(255, '/'), "v"));
        EXPECT_FALSE(event.exists(TARGET + "/a"));
    }

    // An empty value nests its dots as well: 255 dots map to a null 256 tokens deep (256 dots are rejected below)
    {
        json::Json event;
        ASSERT_NO_FATAL_FAILURE(mapInto(deepKey(256, '.') + "=", event));
        EXPECT_TRUE(event.isNull(TARGET + "/" + deepKey(256, '/')));
        EXPECT_EQ(event.size(TARGET), 1u);
    }

    // Empty-value branch at the exact boundary (D16): literal '/' in the key ARE tokens even for an empty
    // value. 256 segments / 255 slashes reach 256 tokens under "/<key>" and map to a flat null; 257 (256
    // slashes) is one token too many and is rejected (ParseT FAILURE + TraceNamesLimit above). This pins the
    // empty branch's guard on its own: dropping it would let the 257-slash empty key through.
    {
        const auto key = deepKey(256, '/');
        json::Json event;
        ASSERT_NO_FATAL_FAILURE(mapInto(key + "=", event));
        EXPECT_TRUE(event.isNull(TARGET + "/" + key));
        EXPECT_EQ(event.size(TARGET), 1u);
    }
}

TEST(KvParserDepth, TraceNamesLimit)
{
    const auto parser = depthParser();
    // Value branch, empty-value branch, and a deep key between two valid pairs
    for (const auto& input : {deepKey(257, '.') + "=v",
                              deepKey(257, '/') + "=",
                              deepKey(257, '.') + "=",
                              "a=1 " + deepKey(257, '.') + "=v b=2"})
    {
        auto result = parser(input);
        ASSERT_TRUE(result.success()) << result.trace();
        ASSERT_TRUE(result.hasValue());

        auto traced = result.value().semParser(result.value().parsed, true);
        ASSERT_TRUE(std::holds_alternative<base::Error>(traced));
        EXPECT_EQ(std::get<base::Error>(traced).message, "parse_kv: key nesting depth exceeds the limit (256)");

        auto untraced = result.value().semParser(result.value().parsed, false);
        ASSERT_TRUE(std::holds_alternative<base::Error>(untraced));
        EXPECT_TRUE(std::get<base::Error>(untraced).message.empty());
    }
}

namespace
{

// Keys that rapidjson reads as array indexes: up to 4294967294, plus one whose overflow it does not detect
const std::string LARGE_NUMERIC_KEYS = "99999999=v 999999999=w 4294967294=x 10000000000=y";

} // namespace

TEST(KvNumericKey, SmallKeyIsMember)
{
    json::Json event;
    ASSERT_NO_FATAL_FAILURE(mapInto("123=v a.5=w", event));
    EXPECT_EQ(event, json::Json {R"({"TargetField":{"123":"v","a":{"5":"w"}}})"});
}

// Large numeric keys are mapped as members without allocating in proportion to their value. Parsed in a child
// whose address space is capped: a regression makes the child die instead of exhausting the host.
TEST(KvNumericKey, LargeKeysBoundedMemory)
{
    SKIP_UNDER_SANITIZER();
    const DeathTestStyleGuard style {"threadsafe"};
    EXPECT_EXIT(
        exitUnderAddressSpaceCap(
            []
            {
                json::Json event;
                event.setObject();
                const auto error = hlp::parser::run(depthParser(), LARGE_NUMERIC_KEYS, event, false);
                return !error.has_value()
                       && event
                              == json::Json {
                                  R"({"TargetField":{"99999999":"v","999999999":"w","4294967294":"x","10000000000":"y"}})"};
            }),
        ::testing::ExitedWithCode(0),
        "");
}

TEST(KvNumericKey, MixedOrderAndRepeats)
{
    const std::vector<std::pair<std::string, std::string>> cases {
        {"a.x=1 5=2", R"({"TargetField":{"a":{"x":"1"},"5":"2"}})"},
        {"5=1 a.7=2", R"({"TargetField":{"5":"1","a":{"7":"2"}}})"},
        {"5=a 5=b", R"({"TargetField":{"5":"b"}})"},
        {"a/5=v", R"({"TargetField":{"a":{"5":"v"}}})"},
        {"123= a/7=", R"({"TargetField":{"123":null,"a":{"7":null}}})"},
    };
    for (const auto& [input, expected] : cases)
    {
        json::Json event;
        ASSERT_NO_FATAL_FAILURE(mapInto(input, event)) << input;
        EXPECT_EQ(event, json::Json {expected.c_str()}) << input;
    }
}
