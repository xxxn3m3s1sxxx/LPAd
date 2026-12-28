/*
 * This file is part of LPAd (https://github.com/muhammad23012009/LPAd)
 * Copyright (c) 2026 Muhammad Asif  <thevancedgamer@mentallysanemainliners.org>
 *
 * This program is free software: you can redistribute it and/or modify
 * it under the terms of the GNU General Public License as published by
 * the Free Software Foundation, version 3.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU
 * General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * along with this program. If not, see <http://www.gnu.org/licenses/>.
 */

#include <errors.h>
#include <profile.h>
#include <profile_cache.h>
#include <security.h>

#include <cstddef>
#include <cstdio>
#include <stdexcept>
#include <string>

namespace {

int g_failures = 0;

#define CHECK(cond)                                                          \
    do {                                                                     \
        if (!(cond)) {                                                       \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond); \
            ++g_failures;                                                    \
        }                                                                    \
    } while (0)

void testIccid()
{
    CHECK(lpad::isValidIccid("8901234567890123456"));     // 19 digits
    CHECK(lpad::isValidIccid("89012345678901234567"));    // 20 digits
    CHECK(lpad::isValidIccid("8901234567890123456F"));    // 19 digits + filler
    CHECK(lpad::isValidIccid("8901234567890123456f"));

    CHECK(!lpad::isValidIccid(""));
    CHECK(!lpad::isValidIccid("890123456789012345"));     // 18
    CHECK(!lpad::isValidIccid("890123456789012345678"));  // 21
    CHECK(!lpad::isValidIccid("890123456789012345F"));    // filler on 19 chars
    CHECK(!lpad::isValidIccid("890123456789012345X"));
    CHECK(!lpad::isValidIccid("89012345678901234 56"));
    CHECK(!lpad::isValidIccid("890123456789012345\n"));
}

void testSmdp()
{
    CHECK(lpad::isValidSmdp("smdp.example.com"));
    CHECK(lpad::isValidSmdp("a.co"));
    CHECK(lpad::isValidSmdp("lpa-gsm.example.org"));

    CHECK(!lpad::isValidSmdp(""));
    CHECK(!lpad::isValidSmdp("localhost"));
    CHECK(!lpad::isValidSmdp("smdp.example.1"));
    CHECK(!lpad::isValidSmdp("smdp.example.c"));
    CHECK(!lpad::isValidSmdp("smdp_example.com"));
    CHECK(!lpad::isValidSmdp("-bad.example.com"));
    CHECK(!lpad::isValidSmdp("bad-.example.com"));
    CHECK(!lpad::isValidSmdp("smdp.example.com/path"));
    CHECK(!lpad::isValidSmdp("smdp.example.com$evil"));
    CHECK(!lpad::isValidSmdp(std::string(254, 'a') + ".com"));
}

void testMatchingId()
{
    CHECK(lpad::isValidMatchingId("ABC123"));
    CHECK(lpad::isValidMatchingId("aB3-_~+/=."));
    CHECK(lpad::isValidMatchingId(std::string(256, 'A')));

    CHECK(!lpad::isValidMatchingId(""));
    CHECK(!lpad::isValidMatchingId(std::string(257, 'A')));
    CHECK(!lpad::isValidMatchingId("aB3-_~+/=. "));
    CHECK(!lpad::isValidMatchingId("abc$def"));
    CHECK(!lpad::isValidMatchingId("abc def"));
    CHECK(!lpad::isValidMatchingId("abc\ndef"));
    CHECK(!lpad::isValidMatchingId("abc\x80" "def"));
}

void testConfirmationCode()
{
    CHECK(lpad::isValidConfirmationCode(""));
    CHECK(lpad::isValidConfirmationCode("123456"));
    CHECK(lpad::isValidConfirmationCode("Ab12"));
    CHECK(!lpad::isValidConfirmationCode(std::string(65, '1')));
    CHECK(!lpad::isValidConfirmationCode("123 456"));
    CHECK(!lpad::isValidConfirmationCode("abc$def"));
}

void testNickname()
{
    CHECK(lpad::isValidNickname("Work"));
    CHECK(lpad::isValidNickname("B\xc3\xbc" "ro")); // UTF-8 umlaut
    CHECK(lpad::isValidNickname(std::string(64, 'a')));

    CHECK(!lpad::isValidNickname(""));
    CHECK(!lpad::isValidNickname(" leading"));
    CHECK(!lpad::isValidNickname("trailing "));
    CHECK(!lpad::isValidNickname(std::string(65, 'a')));
    CHECK(!lpad::isValidNickname("bad\nname"));
    CHECK(!lpad::isValidNickname(std::string("bad\x7f" "name")));
}

void testParseActivationCode()
{
    lpad::ActivationCodeParts parts;
    CHECK(lpad::parseActivationCode("LPA:1$smdp.example.com$ABCD1234", parts));
    CHECK(parts.smdp == "smdp.example.com");
    CHECK(parts.matchingId == "ABCD1234");
    CHECK(parts.confirmationCode.empty());

    CHECK(lpad::parseActivationCode("LPA:1$smdp.example.com$ABCD1234$123456", parts));
    CHECK(parts.smdp == "smdp.example.com");
    CHECK(parts.matchingId == "ABCD1234");
    CHECK(parts.confirmationCode == "123456");

    const char* invalid[] = {
        "",
        "LPA:2$smdp.example.com$ABCD1234",
        "smdp.example.com$ABCD1234",
        "LPA:1$smdp.example.com",
        "LPA:1$smdp.example.com$",
        "LPA:1$smdp.example.com$ABCD1234$",
        "LPA:1$smdp.example.com$ABCD1234$1234$extra",
        "LPA:1$localhost$ABCD1234",
        "LPA:1$smdp.example.com$AB$CD$1",
        "LPA:1$smdp.example.com$ABCD$bad$code",
        "LPA:1$smdp.example.com$ABCD1234$bad\ncode",
    };
    for (const char* code : invalid)
        CHECK(!lpad::parseActivationCode(code, parts));
}

void testRedaction()
{
    const std::string iccid = "8901234567890123456";
    const std::string masked = lpad::redactIccid(iccid);
    CHECK(masked.size() == iccid.size());
    CHECK(masked.substr(0, 4) == "8901");
    CHECK(masked.substr(masked.size() - 4) == "3456");
    CHECK(masked.find('*') != std::string::npos);
    CHECK(masked.find(iccid.substr(4, 11)) == std::string::npos);
    CHECK(masked != iccid);

    CHECK(lpad::redactIccid("") == "<redacted>");
    CHECK(lpad::redactIccid("not-an-iccid") == "<redacted>");
    CHECK(lpad::redactSecret("super-secret-matching-id") == "<redacted>");
    CHECK(lpad::redactSecret("").find("secret") == std::string::npos);
}

void testErrorMapping()
{
    CHECK(std::string(lpad::mapErrorTypeToDbus(LPAException::ErrorType::BUSY).name) ==
          "com.ubports.lpa.Error.Busy");
    CHECK(std::string(lpad::mapErrorTypeToDbus(LPAException::ErrorType::INVALID_ARGUMENT).name) ==
          "com.ubports.lpa.Error.InvalidArgument");
    CHECK(std::string(lpad::mapErrorTypeToDbus(LPAException::ErrorType::PROFILE_NOT_FOUND).name) ==
          "com.ubports.lpa.Error.ProfileNotFound");

    for (int t = 0; t <= static_cast<int>(LPAException::ErrorType::PROFILE_DELETE_ERROR); ++t) {
        auto info = lpad::mapErrorTypeToDbus(static_cast<LPAException::ErrorType>(t));
        CHECK(info.name != nullptr);
        CHECK(info.message != nullptr);
        CHECK(std::string(info.name).starts_with("com.ubports.lpa.Error"));
        CHECK(std::string(info.message).find('$') == std::string::npos);
    }

    try {
        throw LPAException(LPAException::ErrorType::AUTHENTICATION_INIT_ERROR,
                           "leaked matching-id ABCD1234 and http status");
    } catch (const std::exception&) {
        auto info = lpad::mapCurrentExceptionToDbus();
        CHECK(std::string(info.message).find("ABCD1234") == std::string::npos);
        CHECK(std::string(info.message).find("leaked") == std::string::npos);
        CHECK(std::string(info.message).find("http") == std::string::npos);
    }

    try {
        throw std::invalid_argument("secret activation code LPA:1$smdp.example.com$ABCD1234");
    } catch (const std::exception&) {
        auto info = lpad::mapCurrentExceptionToDbus();
        CHECK(std::string(info.name) == "com.ubports.lpa.Error.InvalidArgument");
        CHECK(std::string(info.message) == "Invalid argument");
    }

    try {
        throw std::runtime_error("internal detail 8901234567890123456");
    } catch (const std::exception&) {
        auto info = lpad::mapCurrentExceptionToDbus();
        CHECK(std::string(info.name) == "com.ubports.lpa.Error");
        CHECK(std::string(info.message) == "eUICC operation failed");
    }
}

void testProfileCache()
{
    ProfileCache cache;
    EuiccProfile profile{"Work", "Operator", "Nick", "8901234567890123456", false};
    cache.insert(profile);
    CHECK(cache.size() == 1);

    CHECK(cache.find("8901234567890123457") == cache.end());
    CHECK(cache.size() == 1); // no entry created by lookup

    try {
        (void)cache.find("not-an-iccid");
        CHECK(false);
    } catch (const LPAException& e) {
        CHECK(e.type() == LPAException::ErrorType::INVALID_ARGUMENT);
    }
    CHECK(cache.size() == 1);

    EuiccProfile bad = profile;
    bad.iccid = "BAD$ICCID";
    try {
        cache.insert(bad);
        CHECK(false);
    } catch (const LPAException& e) {
        CHECK(e.type() == LPAException::ErrorType::INVALID_ARGUMENT);
    }
    CHECK(cache.size() == 1);

    try {
        cache.erase("invalid");
        CHECK(false);
    } catch (const LPAException& e) {
        CHECK(e.type() == LPAException::ErrorType::INVALID_ARGUMENT);
    }
    CHECK(cache.size() == 1);

    auto it = cache.find("8901234567890123456");
    CHECK(it != cache.end() && it->second.profileName == "Work");
    cache.erase("8901234567890123456");
    CHECK(cache.empty());
}

} // namespace

int main()
{
    testIccid();
    testSmdp();
    testMatchingId();
    testConfirmationCode();
    testNickname();
    testParseActivationCode();
    testRedaction();
    testErrorMapping();
    testProfileCache();

    if (g_failures != 0) {
        std::fprintf(stderr, "%d check(s) failed\n", g_failures);
        return 1;
    }
    std::puts("security_test: all checks passed");
    return 0;
}
