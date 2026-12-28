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

#ifndef PROFILE_CACHE_H
#define PROFILE_CACHE_H

#include <errors.h>
#include <profile.h>
#include <security.h>

#include <cstddef>
#include <map>
#include <string>

// ICCID-keyed profile cache: lookups and removals never insert default entries.
class ProfileCache
{
public:
    using Map = std::map<std::string, EuiccProfile>;
    using iterator = Map::iterator;
    using const_iterator = Map::const_iterator;

    iterator find(const std::string& iccid)
    {
        requireValidIccid(iccid);
        return m_entries.find(iccid);
    }

    const_iterator find(const std::string& iccid) const
    {
        requireValidIccid(iccid);
        return m_entries.find(iccid);
    }

    void insert(const EuiccProfile& profile)
    {
        requireValidIccid(profile.iccid);
        m_entries[profile.iccid] = profile;
    }

    void erase(const std::string& iccid)
    {
        requireValidIccid(iccid);
        m_entries.erase(iccid);
    }

    void clear() { m_entries.clear(); }
    std::size_t size() const { return m_entries.size(); }
    bool empty() const { return m_entries.empty(); }

    iterator begin() { return m_entries.begin(); }
    iterator end() { return m_entries.end(); }
    const_iterator begin() const { return m_entries.begin(); }
    const_iterator end() const { return m_entries.end(); }

private:
    static void requireValidIccid(const std::string& iccid)
    {
        if (!lpad::isValidIccid(iccid))
            throw LPAException(LPAException::ErrorType::INVALID_ARGUMENT, "Invalid ICCID");
    }

    Map m_entries;
};

#endif
