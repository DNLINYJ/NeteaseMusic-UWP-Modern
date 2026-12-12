#include "daily_history.h"
#include "json_int64.h"
#include "playlist_core.h"
#include "privilege_content.h"
#include "refresh_core.h"
#include <iostream>
#include <stdexcept>
#include <filesystem>
#include <winrt/Windows.Data.Json.h>
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.Foundation.Collections.h>
#include <winrt/Windows.Security.Cryptography.h>
#include <winrt/Windows.Security.Cryptography.Core.h>
#include <winrt/Windows.Web.Http.h>

extern "C" std::uint64_t NcmAuthEpoch() noexcept {
    return 1;
}
bool NcmRefreshTokenAllowed(std::wstring const&) noexcept {
    return true;
}

using namespace winrt;
using namespace Windows::Data::Json;
using namespace Windows::Foundation;
using namespace Windows::Security::Cryptography;
using namespace Windows::Security::Cryptography::Core;
using namespace Windows::Web::Http;

static void Check(bool cond, char const* msg) {
    if (!cond) throw std::runtime_error(msg);
}

static std::wstring MakeEapiForm(std::wstring const& signPath, std::wstring const& jsonBody) {
    auto utf8 = [](std::wstring const& s) {
        return CryptographicBuffer::ConvertStringToBinary(hstring(s), BinaryStringEncoding::Utf8);
    };
    auto md5 = HashAlgorithmProvider::OpenAlgorithm(HashAlgorithmNames::Md5());
    auto digest = CryptographicBuffer::EncodeToHexString(
        md5.HashData(utf8(L"nobody" + signPath + L"use" + jsonBody + L"md5forencrypt")));
    auto plain = signPath + L"-36cd479b6b5-" + jsonBody + L"-36cd479b6b5-" + std::wstring(digest);
    auto aes = SymmetricKeyAlgorithmProvider::OpenAlgorithm(SymmetricAlgorithmNames::AesEcbPkcs7());
    auto key = aes.CreateSymmetricKey(utf8(L"e82ckenh8dichen8"));
    auto hex = CryptographicBuffer::EncodeToHexString(CryptographicEngine::Encrypt(key, utf8(plain), nullptr));
    return L"params=" + std::wstring(hex);
}

int main() {
    init_apartment(apartment_type::multi_threaded);
    try {
        // 1. 06:00 UTC+8 rollover (= UTC + 2h).
        // 2026-12-07 05:59:59 UTC+8 == 2026-12-06 21:59:59 UTC == 1796594399
        // 2026-12-07 06:00:00 UTC+8 == 2026-12-06 22:00:00 UTC == 1796594400
        Check(ncm::DailyRecommendDateFromUtcSeconds(1796594399ULL) == L"2026-12-06", "rollover before 06:00");
        Check(ncm::DailyRecommendDateFromUtcSeconds(1796594400ULL) == L"2026-12-07", "rollover at 06:00");

        // 2. Date validation & path-traversal rejection.
        Check(ncm::IsValidHistoryDate(L"2026-12-06"), "valid date");
        Check(!ncm::IsValidHistoryDate(L"../2026-12"), "traversal rejected");
        Check(!ncm::IsValidHistoryDate(L"2026-12-06\\x"), "backslash rejected");
        Check(!ncm::IsValidHistoryDate(L"2026-13-01"), "month 13 rejected");
        Check(!ncm::IsValidHistoryDate(L"2026-00-10"), "month 00 rejected");
        Check(!ncm::IsValidHistoryDate(L"1999-01-01"), "old year rejected");

        // 3. ParseHistoryRecentJson (including null description & deduplication).
        auto recent = ncm::ParseHistoryRecentJson(
            LR"({"code":200,"data":{"dates":["2026-12-06","bad-date","2026-12-05","2026-12-06"],"description":null,"noHistoryMessage":"黑胶VIP可查看近期5次历史记录"}})");
        Check(recent.ok && recent.code == 200 && recent.dates.size() == 2 && recent.dates[0] == L"2026-12-06" &&
                  recent.dates[1] == L"2026-12-05" && recent.description.empty() &&
                  recent.noHistoryMessage.find(L"黑胶VIP") != std::wstring::npos,
              "ParseHistoryRecentJson mismatch");

        // 4. ConvertHistoryDetailToV1RecommendJson (with null fields + privilege backfill).
        std::wstring detailJson = LR"({
            "code": 200,
            "data": {
                "songs": [
                    {
                        "id": 1859245776,
                        "name": "测试歌曲A",
                        "ar": [{"id": 6452, "name": "歌手甲", "tns": ["Artist A"], "alias": []}],
                        "al": {"id": 129999, "name": "测试专辑", "picUrl": "https://p2.music.126.net/hFMQQMyFJzKoXn2sMRT9dQ==/109951174102570642.jpg", "pic": 109951174102570642, "pic_str": "109951174102570642"},
                        "dt": 241000,
                        "alia": ["别名1"],
                        "tns": [],
                        "mv": null,
                        "cd": "01",
                        "no": 3,
                        "pop": 95,
                        "fee": 8,
                        "st": 0,
                        "copyrightId": 7001,
                        "h": {"br": 320000, "fid": 0, "size": 9640000, "vd": -41000, "sr": 44100},
                        "m": {"br": 192000, "fid": 0, "size": 5780000, "vd": -41000, "sr": 44100},
                        "l": {"br": 128000, "fid": 0, "size": 3850000, "vd": -41000, "sr": 44100},
                        "reason": null,
                        "recommendReason": "根据你喜欢的单曲推荐",
                        "alg": "itembased"
                    },
                    {
                        "id": 200000001,
                        "name": "测试歌曲B",
                        "ar": [{"id": 100, "name": "歌手乙"}],
                        "al": {"id": 200, "name": "专辑B", "pic": 109951174102570647, "picUrl": "https://p1.music.126.net/b.jpg"},
                        "dt": 180000,
                        "mv": 555666,
                        "privilege": {"id": 200000001, "fee": 0, "payed": 0, "st": 0, "pl": 320000, "dl": 320000, "sp": 7, "cp": 1, "subp": 1, "cs": false, "maxbr": 999000, "fl": 320000, "toast": false, "flag": 0}
                    }
                ]
            }
        })";
        auto missing = ncm::MissingPrivilegeSongIds(detailJson);
        Check(missing.size() == 1 && missing[0] == L"1859245776", "MissingPrivilegeSongIds mismatch");
        std::wstring extraPrivs =
            LR"({"code":200,"privileges":[{"id":1859245776,"fee":8,"payed":0,"st":0,"pl":128000,"dl":0,"sp":7,"cp":1,"subp":1,"cs":false,"maxbr":999000,"fl":128000,"toast":false,"flag":0}]})";
        auto v1Text = ncm::ConvertHistoryDetailToV1RecommendJson(detailJson, extraPrivs);
        auto v1 = JsonObject::Parse(hstring(v1Text));
        Check(v1.GetNamedNumber(L"code") == 200, "v1 code != 200");
        auto recs = v1.GetNamedArray(L"recommend");
        Check(recs.Size() == 2, "v1 recommend count != 2");
        auto s0 = recs.GetObjectAt(0);
        Check(static_cast<std::int64_t>(s0.GetNamedNumber(L"id")) == 1859245776LL, "song0 id");
        Check(s0.GetNamedString(L"name") == L"测试歌曲A", "song0 name");
        Check(s0.GetNamedNumber(L"duration") == 241000, "song0 duration");
        Check(s0.GetNamedNumber(L"mvid") == 0, "song0 null mv normalized to 0");
        Check(s0.GetNamedString(L"reason") == L"根据你喜欢的单曲推荐", "song0 reason fallback");
        Check(s0.GetNamedString(L"commentThreadId") == L"R_SO_4_1859245776", "song0 commentThreadId");
        Check(s0.GetNamedArray(L"artists").GetObjectAt(0).GetNamedString(L"name") == L"歌手甲", "song0 artist");
        Check(s0.GetNamedObject(L"album").GetNamedString(L"picUrl") ==
                  L"https://p2.music.126.net/hFMQQMyFJzKoXn2sMRT9dQ==/109951174102570642.jpg",
              "song0 album picUrl");
        Check(s0.GetNamedObject(L"album").GetNamedString(L"picId_str") == L"109951174102570642", "song0 picId_str");
        // Verify exact 18-digit pic/picId (> 2^53) survived without IEEE-754 double rounding!
        Check(v1Text.find(L"\"pic\":109951174102570642") != std::wstring::npos, "song0 exact pic preserved");
        Check(v1Text.find(L"\"picId\":109951174102570642") != std::wstring::npos, "song0 exact picId preserved");
        Check(v1Text.find(L"\"pic\":109951174102570647") != std::wstring::npos,
              "song1 exact pic without pic_str preserved");
        Check(v1Text.find(L"109951174102570640") == std::wstring::npos, "no double-rounded picId");
        Check(v1Text.find(L"e+17") == std::wstring::npos, "no scientific notation for picId");
        Check(s0.GetNamedObject(L"hMusic").GetNamedNumber(L"bitrate") == 320000, "song0 hMusic bitrate");
        Check(s0.GetNamedObject(L"bMusic").GetNamedNumber(L"bitrate") == 128000, "song0 bMusic fallback");
        Check(s0.GetNamedObject(L"privilege").GetNamedNumber(L"pl") == 128000, "song0 backfilled privilege");
        auto s1 = recs.GetObjectAt(1);
        Check(s1.GetNamedNumber(L"mvid") == 555666 && s1.GetNamedObject(L"privilege").GetNamedNumber(L"pl") == 320000,
              "song1 mvid & privilege");

        // 5. MergeHistoryDates (exclude today, dedup cloud+local, sort desc).
        auto merged = ncm::MergeHistoryDates({L"2026-12-07", L"2026-12-06", L"2026-12-05"},
                                             {L"2026-12-07", L"2026-12-06", L"2026-12-03"}, L"2026-12-07");
        Check(merged.size() == 3, "merged size");
        Check(merged[0].date == L"2026-12-06" && merged[0].cloud && merged[0].local, "merged[0]");
        Check(merged[1].date == L"2026-12-05" && merged[1].cloud && !merged[1].local, "merged[1]");
        Check(merged[2].date == L"2026-12-03" && !merged[2].cloud && merged[2].local, "merged[2]");

        // 6. Account scope extraction.
        Check(ncm::ExtractAccountScopeIdFromUserSettingsJson(LR"({"id":12345678,"userName":"x"})") == L"12345678",
              "account id");
        Check(ncm::ExtractAccountScopeIdFromUserSettingsJson(LR"({"account":{"id":987654}})") == L"987654",
              "nested account id");
        Check(ncm::ExtractAccountScopeIdFromUserSettingsJson(LR"({"userId":555666})") == L"555666", "profile userId");
        Check(ncm::ExtractAccountScopeIdFromUserSettingsJson(LR"({"invalid":true})").empty(), "invalid account");

        // 7. Local archive write/list/read/prune/traversal guard.
        auto tempDir = (std::filesystem::temp_directory_path() / L"ncm_daily_history_test_tmp").wstring();
        std::filesystem::remove_all(tempDir);
        Check(!ncm::SaveLocalDailyArchiveFile(tempDir, L"../evil", v1Text, 2), "traversal write rejected");
        Check(!ncm::SaveLocalDailyArchiveFile(tempDir, L"2026-12-04", LR"({"code":200,"recommend":[]})", 2),
              "empty recommend rejected");
        Check(ncm::SaveLocalDailyArchiveFile(tempDir, L"2026-12-04", v1Text, 2), "save 12-04");
        Check(ncm::SaveLocalDailyArchiveFile(tempDir, L"2026-12-05", v1Text, 2), "save 12-05");
        Check(ncm::SaveLocalDailyArchiveFile(tempDir, L"2026-12-06", v1Text, 2), "save 12-06 + prune");
        auto listed = ncm::ListLocalDailyArchiveDates(tempDir);
        Check(listed.size() == 2 && listed[0] == L"2026-12-06" && listed[1] == L"2026-12-05", "prune kept newest 2");
        auto readBack = ncm::ReadLocalDailyArchiveFile(tempDir, L"2026-12-06");
        Check(readBack && readBack->find(L"1859245776") != std::wstring::npos, "readback content");
        Check(!ncm::ReadLocalDailyArchiveFile(tempDir, L"2026-12-04").has_value(), "pruned file gone");
        std::filesystem::remove_all(tempDir);

        // 8. IsDailyRecommendRequest & EapiFormWantsEncryptedResponse.
        HttpRequestMessage req(HttpMethod::Post(), Uri(L"https://music.163.com/eapi/v1/discovery/recommend/songs"));
        Check(ncm::IsDailyRecommendRequest(req), "daily recommend URI matched");
        HttpRequestMessage other(HttpMethod::Post(),
                                 Uri(L"https://music.163.com/eapi/v1/discovery/recommend/resource"));
        Check(!ncm::IsDailyRecommendRequest(other), "other URI rejected");
        auto formTrue = MakeEapiForm(L"/api/v1/discovery/recommend/songs", LR"({"e_r":true,"header":{}})");
        auto formFalse = MakeEapiForm(L"/api/v1/discovery/recommend/songs", LR"({"e_r":false,"header":{}})");
        Check(ncm::EapiFormWantsEncryptedResponse(formTrue, L"/api/v1/discovery/recommend/songs") == true, "e_r true");
        Check(ncm::EapiFormWantsEncryptedResponse(formFalse, L"/api/v1/discovery/recommend/songs") == false,
              "e_r false");

        // 9. Exact 64-bit integer JSON preservation, sentinel escaping, EAPI round-trip,
        //    legacy rounded archive self-healing, and CompletePlaylist pic/coverImgId preservation.
        {
            std::wstring tricky =
                LR"({"pic":109951174102570642,"neg":-109951174102570643,"safe":9007199254740991,"flt":1.5,"lit":"__NCM_I64__:109951174102570642","esc":"\u005f_NCM_I64__:109951174102570642"})";
            auto parsed = ncm::ParseJsonPreservingInt64(tricky);
            auto roundTripped = ncm::StringifyJsonPreservingInt64(parsed);
            Check(roundTripped.find(L"\"pic\":109951174102570642") != std::wstring::npos, "tricky pic exact");
            Check(roundTripped.find(L"\"neg\":-109951174102570643") != std::wstring::npos, "tricky neg exact");
            Check(roundTripped.find(L"\"safe\":9007199254740991") != std::wstring::npos, "tricky safe exact");
            Check(roundTripped.find(L"\"lit\":\"__NCM_I64__:109951174102570642\"") != std::wstring::npos,
                  "sentinel literal preserved as string");
            Check(roundTripped.find(L"\"esc\":\"__NCM_I64__:109951174102570642\"") != std::wstring::npos,
                  "unicode-escaped sentinel literal preserved as string");

            // EAPI encode/decode round-trip preserves 18-digit integers.
            bool encFlag = false;
            auto encodedBuf = ncm::EncodeEapiResponse(parsed, true);
            auto decodedRaw = ncm::DecodeEapiResponseRaw(encodedBuf, encFlag);
            Check(encFlag && decodedRaw.find(L"\"pic\":109951174102570642") != std::wstring::npos,
                  "EAPI round-trip exact pic");

            // Legacy rounded archive self-healing on ReadLocalDailyArchiveFile (both integer & scientific notation).
            auto healDir = (std::filesystem::temp_directory_path() / L"ncm_daily_history_heal_tmp").wstring();
            std::filesystem::remove_all(healDir);
            std::wstring legacyRounded =
                LR"({"code":200,"recommend":[{"id":3447540664,"name":"Letters to me","album":{"id":403665091,"name":"Letters to me","pic":109951174102570640,"picId":1.0995117410257064e+17,"picUrl":"https://p2.music.126.net/hFMQQMyFJzKoXn2sMRT9dQ==/109951174102570642.jpg"}}]})";
            Check(ncm::SaveLocalDailyArchiveFile(healDir, L"2026-12-07", legacyRounded, 10),
                  "save legacy rounded fixture");
            auto healed = ncm::ReadLocalDailyArchiveFile(healDir, L"2026-12-07");
            Check(healed.has_value(), "read legacy rounded fixture");
            Check(healed->find(L"\"pic\":109951174102570642") != std::wstring::npos, "legacy rounded pic healed");
            Check(healed->find(L"\"picId\":109951174102570642") != std::wstring::npos,
                  "legacy sci-notation picId healed");
            Check(healed->find(L"109951174102570640") == std::wstring::npos, "legacy rounded pic removed");
            std::filesystem::remove_all(healDir);

            // CompletePlaylist preserves 18-digit coverImgId, avatarImgId, and song al.pic in source & fetched batches.
            std::wstring plSource = LR"({
                "code": 200,
                "playlist": {
                    "id": 999001,
                    "coverImgId": 109951174102570643,
                    "creator": {"avatarImgId": 109951174102570645},
                    "trackCount": 2,
                    "trackIds": [{"id": 3447540664}, {"id": 3447540665}],
                    "tracks": [{"id": 3447540664, "name": "Letters to me", "al": {"id": 403665091, "pic": 109951174102570642}}]
                },
                "privileges": [{"id": 3447540664, "st": 0}]
            })";
            ncm::Transport mockTransport = [](std::wstring const& endpoint, JsonObject const&) {
                Check(endpoint == L"/api/v3/song/detail", "mock transport endpoint");
                return ncm::ParseJsonPreservingInt64(
                    LR"({"code":200,"songs":[{"id":3447540665,"name":"Track 2","al":{"id":403665092,"pic":109951174102570649}}],"privileges":[{"id":3447540665,"st":0}]})");
            };
            auto completed = ncm::CompletePlaylist(plSource, mockTransport, 400);
            Check(completed.json.find(L"\"coverImgId\":109951174102570643") != std::wstring::npos,
                  "playlist coverImgId exact");
            Check(completed.json.find(L"\"avatarImgId\":109951174102570645") != std::wstring::npos,
                  "playlist avatarImgId exact");
            Check(completed.json.find(L"\"pic\":109951174102570642") != std::wstring::npos,
                  "playlist source track pic exact");
            Check(completed.json.find(L"\"pic\":109951174102570649") != std::wstring::npos,
                  "playlist fetched track pic exact");
        }

        // 10. Daily recommend dislike request matching, EAPI form parsing, and response stabilization.
        {
            HttpRequestMessage dislikeReq(HttpMethod::Post(),
                                          Uri(L"https://music.163.com/eapi/v1/discovery/recommend/dislike"));
            auto dislikeForm = MakeEapiForm(
                L"/api/v1/discovery/recommend/dislike",
                LR"({"resType":4,"resId":3447540664,"limit":null,"e_r":true,"header":"{\"os\":\"uwp\",\"appver\":\"1.4.1\",\"MUSIC_U\":\"tok123\"}"})");
            dislikeReq.Content(HttpBufferContent(
                CryptographicBuffer::ConvertStringToBinary(hstring(dislikeForm), BinaryStringEncoding::Utf8)));
            Check(ncm::IsDailyRecommendDislikeRequest(dislikeReq), "dislike URI matched");

            HttpRequestMessage dislikeGet(HttpMethod::Get(),
                                          Uri(L"https://music.163.com/eapi/v1/discovery/recommend/dislike"));
            Check(!ncm::IsDailyRecommendDislikeRequest(dislikeGet), "GET dislike rejected");
            Check(!ncm::IsDailyRecommendDislikeRequest(req), "songs URI not matched as dislike");

            auto parsed = ncm::ParseDailyDislikeEapiForm(dislikeForm);
            Check(parsed.has_value(), "ParseDailyDislikeEapiForm succeeded");
            Check(parsed->resType == 4 && parsed->resId == 3447540664LL, "dislike resType & resId");
            Check(parsed->wantsEncrypted == true && parsed->stringHeader, "dislike e_r & stringHeader");
            Check(parsed->cookieHeader.find(L"MUSIC_U=tok123") != std::wstring::npos, "dislike cookie extracted");

            // Non-song dislike (e.g. resType=1) parses cleanly with resType != 4.
            auto nonSongForm = MakeEapiForm(L"/api/v1/discovery/recommend/dislike",
                                            LR"({"resType":1,"resId":999,"e_r":false,"header":{"os":"uwp"}})");
            auto nonSong = ncm::ParseDailyDislikeEapiForm(nonSongForm);
            Check(nonSong.has_value() && nonSong->resType == 1 && nonSong->wantsEncrypted == false &&
                      !nonSong->stringHeader,
                  "non-song dislike parsed");

            // Wrong signed route rejected.
            Check(!ncm::ParseDailyDislikeEapiForm(formTrue).has_value(), "wrong route rejected");

            // BuildDailyDislikeResponseJson removes disliked IDs, preserves order + 18-digit picIds,
            // and formats output as RecommendDislikeResponse<Song> ({"code":200,"data":[...]}).
            std::wstring todayRec = LR"({
                "code": 200,
                "recommend": [
                    {"id": 3447540664, "name": "Disliked Song", "album": {"id": 1, "pic": 109951174102570642, "picUrl": "https://p2.music.126.net/a/109951174102570642.jpg"}},
                    {"id": 3447540665, "name": "Kept Song 1", "album": {"id": 2, "pic": 109951174102570647, "picUrl": "https://p2.music.126.net/b/109951174102570647.jpg"}},
                    {"id": 3447540666, "name": "Kept Song 2", "album": {"id": 3, "pic": 109951174102570649, "picUrl": "https://p2.music.126.net/c/109951174102570649.jpg"}}
                ]
            })";
            std::wstring updatedRec;
            auto dislikeJson = ncm::BuildDailyDislikeResponseJson(todayRec, {3447540664LL}, &updatedRec);
            Check(dislikeJson.has_value(), "BuildDailyDislikeResponseJson succeeded");
            auto dObj = JsonObject::Parse(hstring(*dislikeJson));
            Check(dObj.GetNamedNumber(L"code") == 200, "dislike resp code 200");
            Check(!dObj.HasKey(L"recommend") && dObj.HasKey(L"data"), "dislike resp uses data key");
            auto dArr = dObj.GetNamedArray(L"data");
            Check(dArr.Size() == 2, "dislike resp has 2 remaining songs");
            Check(static_cast<std::int64_t>(dArr.GetObjectAt(0).GetNamedNumber(L"id")) == 3447540665LL &&
                      static_cast<std::int64_t>(dArr.GetObjectAt(1).GetNamedNumber(L"id")) == 3447540666LL,
                  "remaining songs preserve exact order");
            Check(dislikeJson->find(L"\"pic\":109951174102570647") != std::wstring::npos &&
                      dislikeJson->find(L"\"pic\":109951174102570649") != std::wstring::npos,
                  "dislike resp preserves exact 18-digit picId");
            auto uObj = JsonObject::Parse(hstring(updatedRec));
            Check(uObj.GetNamedArray(L"recommend").Size() == 2, "updated recommend json synced");

            // Disliking every remaining song returns nullopt rather than blanking the UI with [].
            Check(!ncm::BuildDailyDislikeResponseJson(todayRec, {3447540664LL, 3447540665LL, 3447540666LL}).has_value(),
                  "empty filtered dislike returns nullopt");
        }

        std::cout << "PASS: daily_history rollover, validation, recent parse, v3->v1 conversion + privilege backfill, "
                     "date merge, account scope, atomic local archive + pruning, EAPI e_r detection, 64-bit picId "
                     "lossless preservation + healing + playlist cover preservation, dislike response stabilization\n";
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "HRESULT 0x" << std::hex << static_cast<unsigned>(e.code()) << " " << to_string(e.message())
                  << "\n";
        return 1;
    } catch (std::exception const& e) {
        std::cerr << "FAIL: " << e.what() << "\n";
        return 1;
    }
}
