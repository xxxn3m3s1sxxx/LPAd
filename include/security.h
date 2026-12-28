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

#ifndef SECURITY_H
#define SECURITY_H

#include <errors.h>

#include <exception>
#include <string>
#include <string_view>

namespace lpad {

struct ActivationCodeParts
{
    std::string smdp;
    std::string matchingId;
    std::string confirmationCode;
};

struct DbusErrorInfo
{
    const char* name;
    const char* message;
};

// 19 or 20 characters: digits only, or 19 digits plus trailing 'F' filler.
bool isValidIccid(std::string_view iccid);

// ASCII FQDN with at least one dot and an alphabetic TLD.
bool isValidSmdp(std::string_view smdp);

// Non-empty, bounded safe-ASCII matching identifier (no '$', whitespace or controls).
bool isValidMatchingId(std::string_view matchingId);

// Empty (absent) or 1..64 alphanumeric characters.
bool isValidConfirmationCode(std::string_view code);

// Non-empty, at most 64 bytes, no control characters, no leading/trailing whitespace.
bool isValidNickname(std::string_view nickname);

// Strict LPA:1$<smdp>$<matching_id>[$<confirmation_code>] parser.
bool parseActivationCode(std::string_view code, ActivationCodeParts& out);

// Masks all but the first and last four digits; non-ICCID input is fully redacted.
std::string redactIccid(std::string_view iccid);

// Never echoes secret material.
std::string redactSecret(std::string_view secret);

// Opt-in only via LPAD_LOG=trace; default false keeps libeuicc APDU/HTTP logs off.
bool traceLoggingEnabled();

// Stable D-Bus error name and fixed, non-sensitive message for LPA error classes.
DbusErrorInfo mapErrorTypeToDbus(LPAException::ErrorType type);

// Maps the currently handled exception (call from inside a catch block).
DbusErrorInfo mapCurrentExceptionToDbus();

} // namespace lpad

#endif
