#pragma once
#include "refresh_core.h"
#include <map>
#include <set>

namespace ncm {
// The original desktop CookieService saves its entire input. Keep unrelated
// session cookies when the refresh response contains only a rotated token.
// Existing Set-Cookie records on the carrier response take precedence.
inline std::wstring LegacyRefreshSnapshot(std::wstring const& persisted, std::vector<std::wstring> const& updates,
                                          std::wstring const& carrier) {
    auto recordName = [](std::wstring const& line) {
        auto fields = ParseCookieHeader(line.substr(0, line.find(L';')));
        if (fields.size() != 1) throw winrt::hresult_invalid_argument(L"Invalid Set-Cookie record");
        return fields.begin()->first;
    };
    std::set<std::wstring> supplied;
    for (auto const& line : SplitSetCookieHeader(carrier))
        supplied.insert(recordName(line));
    std::map<std::wstring, std::wstring> records;
    for (auto const& line : SplitSetCookieHeader(persisted)) {
        auto pairs = ParseCookieHeader(NormalizeStoredCookieHeader(line));
        if (pairs.size() == 1 && line.find(L';') != line.npos) {
            // An original Set-Cookie record, or a one-cookie QQ header with a
            // trailing semicolon. Keep its scope/attributes only while live.
            auto name = pairs.begin()->first;
            if (!MergeSetCookies(L"", {line}).empty() && !pairs.begin()->second.empty())
                records[name] = line;
            else
                records.erase(name);
        } else {
            // QQ stores ordinary semicolon-separated Cookie pairs. All are
            // already in this package's music.163.com application session.
            for (auto const& [name, value] : pairs) {
                if (!value.empty())
                    records[name] = name + L"=" + value;
                else
                    records.erase(name);
            }
        }
    }
    for (auto const& line : updates) {
        auto name = recordName(line);
        // The input updates have already passed core's refresh scope checks.
        // The legacy parser ignores expiry when interpreting the cookie value.
        // Omit a deleted cookie from its replacement snapshot.
        if (MergeSetCookies(L"", {line}).empty())
            records.erase(name);
        else
            records[name] = line;
    }
    std::wstring appended;
    for (auto const& [name, line] : records) {
        if (supplied.contains(name)) continue;
        if (!appended.empty()) appended += L", ";
        appended += line;
    }
    return appended;
}
} // namespace ncm
