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

#include <security.h>

#include <array>
#include <cstddef>
#include <cstdlib>
#include <stdexcept>

namespace lpad {
namespace {

constexpr std::string_view kActivationPrefix = "LPA:1$";

bool isAsciiAlpha(char c)
{
    return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

bool isAsciiAlnum(char c)
{
    return isAsciiAlpha(c) || (c >= '0' && c <= '9');
}

bool isMatchingChar(char c)
{
    return isAsciiAlnum(c) || c == '.' || c == '_' || c == '~' ||
           c == '+' || c == '/' || c == '=' || c == '-';
}

} // namespace

bool isValidIccid(std::string_view iccid)
{
    if (iccid.size() != 19 && iccid.size() != 20)
        return false;

    std::size_t digitCount = iccid.size();
    if (iccid.size() == 20 && (iccid.back() == 'F' || iccid.back() == 'f'))
        digitCount = 19;

    for (std::size_t i = 0; i < digitCount; ++i) {
        if (iccid[i] < '0' || iccid[i] > '9')
            return false;
    }
    return true;
}

bool isValidSmdp(std::string_view smdp)
{
    if (smdp.empty() || smdp.size() > 253)
        return false;

    std::size_t labelStart = 0;
    std::size_t labelCount = 0;
    while (labelStart <= smdp.size()) {
        std::size_t dot = smdp.find('.', labelStart);
        std::size_t labelEnd = (dot == std::string_view::npos) ? smdp.size() : dot;
        std::size_t labelLen = labelEnd - labelStart;

        if (labelLen == 0 || labelLen > 63)
            return false;
        if (smdp[labelStart] == '-' || smdp[labelEnd - 1] == '-')
            return false;
        for (std::size_t i = labelStart; i < labelEnd; ++i) {
            if (!isAsciiAlnum(smdp[i]) && smdp[i] != '-')
                return false;
        }

        ++labelCount;
        if (dot == std::string_view::npos)
            break;
        labelStart = dot + 1;
    }

    if (labelCount < 2)
        return false;
    // TLD must be alphabetic and at least two characters.
    std::size_t lastDot = smdp.rfind('.');
    std::string_view tld = smdp.substr(lastDot + 1);
    return tld.size() >= 2 && isAsciiAlpha(tld[0]) && isAsciiAlpha(tld.back());
}

bool isValidMatchingId(std::string_view matchingId)
{
    if (matchingId.empty() || matchingId.size() > 256)
        return false;
    for (char c : matchingId) {
        if (!isMatchingChar(c))
            return false;
    }
    return true;
}

bool isValidConfirmationCode(std::string_view code)
{
    if (code.empty())
        return true;
    if (code.size() > 64)
        return false;
    for (char c : code) {
        if (!isAsciiAlnum(c))
            return false;
    }
    return true;
}

bool isValidNickname(std::string_view nickname)
{
    if (nickname.empty() || nickname.size() > 64)
        return false;
    unsigned char first = static_cast<unsigned char>(nickname.front());
    unsigned char last = static_cast<unsigned char>(nickname.back());
    if (first <= ' ' || last <= ' ')
        return false;
    for (char c : nickname) {
        unsigned char uc = static_cast<unsigned char>(c);
        if (uc < 0x20 || uc == 0x7f)
            return false;
    }
    return true;
}

bool parseActivationCode(std::string_view code, ActivationCodeParts& out)
{
    if (code.substr(0, kActivationPrefix.size()) != kActivationPrefix)
        return false;

    std::array<std::string_view, 3> fields{};
    std::size_t fieldCount = 0;
    std::size_t pos = kActivationPrefix.size();
    while (pos < code.size() && fieldCount < fields.size()) {
        std::size_t sep = code.find('$', pos);
        if (sep == std::string_view::npos) {
            fields[fieldCount++] = code.substr(pos);
            pos = code.size();
        } else {
            fields[fieldCount++] = code.substr(pos, sep - pos);
            pos = sep + 1;
        }
    }
    if (pos < code.size() || fieldCount < 2 || code.back() == '$')
        return false;
    if (!isValidSmdp(fields[0]) || !isValidMatchingId(fields[1]))
        return false;
    if (fieldCount == 3 && (fields[2].empty() || !isValidConfirmationCode(fields[2])))
        return false;

    out.smdp = std::string(fields[0]);
    out.matchingId = std::string(fields[1]);
    out.confirmationCode = (fieldCount == 3) ? std::string(fields[2]) : std::string();
    return true;
}

std::string redactIccid(std::string_view iccid)
{
    if (!isValidIccid(iccid))
        return "<redacted>";
    constexpr std::size_t visible = 4;
    std::string masked(iccid.substr(0, visible));
    masked.append(iccid.size() - 2 * visible, '*');
    masked.append(iccid.substr(iccid.size() - visible));
    return masked;
}

std::string redactSecret(std::string_view)
{
    return "<redacted>";
}

bool traceLoggingEnabled()
{
    const char* value = std::getenv("LPAD_LOG");
    return value != nullptr && std::string_view(value) == "trace";
}

DbusErrorInfo mapErrorTypeToDbus(LPAException::ErrorType type)
{
    switch (type) {
    case LPAException::ErrorType::BUSY:
        return {"com.ubports.lpa.Error.Busy", "eUICC is busy"};
    case LPAException::ErrorType::INVALID_ARGUMENT:
        return {"com.ubports.lpa.Error.InvalidArgument", "Invalid argument"};
    case LPAException::ErrorType::PROFILE_NOT_FOUND:
        return {"com.ubports.lpa.Error.ProfileNotFound", "Profile not found"};
    case LPAException::ErrorType::EUICC_CHALLENGE_ERROR:
        return {"com.ubports.lpa.Error.ChallengeError", "Failed to get eUICC challenge"};
    case LPAException::ErrorType::AUTHENTICATION_INIT_ERROR:
        return {"com.ubports.lpa.Error.AuthenticationInitError", "SM-DP+ authentication initialization failed"};
    case LPAException::ErrorType::SERVER_AUTH_ERROR:
        return {"com.ubports.lpa.Error.ServerAuthError", "SM-DP+ server authentication failed"};
    case LPAException::ErrorType::CLIENT_AUTH_ERROR:
        return {"com.ubports.lpa.Error.ClientAuthError", "eUICC client authentication failed"};
    case LPAException::ErrorType::PROFILE_DOWNLOAD_ERROR:
        return {"com.ubports.lpa.Error.ProfileDownloadError", "Failed to download profile"};
    case LPAException::ErrorType::PROFILE_INSTALL_ERROR:
        return {"com.ubports.lpa.Error.ProfileInstallError", "Failed to install profile"};
    case LPAException::ErrorType::PROFILE_INSTALL_REJECTED:
        return {"com.ubports.lpa.Error.ProfileInstallRejected", "Profile install rejected by user"};
    case LPAException::ErrorType::PROFILE_ENABLE_ERROR:
        return {"com.ubports.lpa.Error.ProfileEnableError", "Failed to enable profile"};
    case LPAException::ErrorType::PROFILE_DISABLE_ERROR:
        return {"com.ubports.lpa.Error.ProfileDisableError", "Failed to disable profile"};
    case LPAException::ErrorType::PROFILE_DELETE_ERROR:
        return {"com.ubports.lpa.Error.ProfileDeleteError", "Failed to delete profile"};
    default:
        return {"com.ubports.lpa.Error", "eUICC operation failed"};
    }
}

DbusErrorInfo mapCurrentExceptionToDbus()
{
    try {
        throw;
    } catch (const LPAException& e) {
        return mapErrorTypeToDbus(e.type());
    } catch (const std::invalid_argument&) {
        return mapErrorTypeToDbus(LPAException::ErrorType::INVALID_ARGUMENT);
    } catch (const std::exception&) {
        return mapErrorTypeToDbus(LPAException::ErrorType::ERROR);
    }
}

} // namespace lpad
