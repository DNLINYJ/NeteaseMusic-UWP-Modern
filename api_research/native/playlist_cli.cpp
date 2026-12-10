#include "playlist_core.h"
#include <fstream>
#include <iostream>
#include <stdexcept>
#include <vector>
#include <winrt/Windows.Foundation.h>
using namespace winrt;
using namespace Windows::Data::Json;

JsonObject Parse(std::wstring_view text) {
    return JsonObject::Parse(hstring(text));
}
void Require(bool value) {
    if (!value) throw std::runtime_error("self-test failed");
}

void SelfTest() {
    auto root = Parse(LR"({"code":200,"playlist":{"trackCount":2507,"trackIds":[],"tracks":[]},"marker":"preserved"})");
    auto ids = root.GetNamedObject(L"playlist").GetNamedArray(L"trackIds");
    for (int i = 1; i <= 2507; ++i)
        ids.Append(Parse(L"{\"id\":" + std::to_wstring(i) + L"}"));
    auto transport = [](std::wstring const& path, JsonObject const& data) {
        Require(path == L"/api/v3/song/detail");
        auto batch = JsonArray::Parse(data.GetNamedString(L"c"));
        Require(batch.Size() <= 400);
        auto result = Parse(LR"({"code":200,"songs":[],"privileges":[]})");
        auto songs = result.GetNamedArray(L"songs"), privs = result.GetNamedArray(L"privileges");
        for (int i = static_cast<int>(batch.Size()) - 1; i >= 0; --i) {
            auto row = batch.GetAt(i).GetObject();
            songs.Append(row);
            auto priv = JsonObject::Parse(row.Stringify());
            priv.Insert(L"st", JsonValue::CreateNumberValue(-1));
            privs.Append(priv);
        }
        return result;
    };
    auto result = ncm::CompletePlaylist(root.Stringify(), transport);
    Require(result.expected == 2507 && result.received == 2507 && result.detailRequests == 7);
    auto completed = Parse(result.json);
    Require(completed.GetNamedString(L"marker") == L"preserved");
    auto tracks = completed.GetNamedObject(L"playlist").GetNamedArray(L"tracks");
    for (unsigned i = 0; i < tracks.Size(); ++i)
        Require(tracks.GetAt(i).GetObject().GetNamedNumber(L"id") == i + 1);
    Require(completed.GetNamedArray(L"privileges").GetAt(2506).GetObject().GetNamedNumber(L"st") == -1);
    bool failed = false;
    try {
        ncm::CompletePlaylist(root.Stringify(),
                              [](auto const&, auto const&) { return Parse(LR"({"code":200,"songs":[]})"); });
    } catch (hresult_error const&) {
        failed = true;
    }
    Require(failed);
    failed = false;
    try {
        ncm::CompletePlaylist(LR"({"code":200,"playlist":{"trackCount":10,"trackIds":[]}})", transport);
    } catch (hresult_error const&) {
        failed = true;
    }
    Require(failed);
    std::cout << "PASS: 2507 tracks, ordering, batch size, permissions, envelope, missing details, truncated IDs\n";
}

int wmain(int argc, wchar_t** argv) {
    init_apartment(apartment_type::multi_threaded);
    try {
        if (argc == 2 && std::wstring_view(argv[1]) == L"--self-test") {
            SelfTest();
            return 0;
        }
        if (argc != 3) {
            std::cerr << "Usage: playlist_cli <public-playlist-id> <output.json> | --self-test\n";
            return 2;
        }
        auto transport = ncm::MakeHttpsTransport(L"");
        auto original = ncm::FetchPlaylist(std::stoll(argv[1]), transport);
        auto result = ncm::CompletePlaylist(original, transport);
        auto text = to_string(result.json);
        std::ofstream stream(argv[2], std::ios::binary);
        stream.write(text.data(), text.size());
        if (!stream) throw std::runtime_error("Output write failed");
        std::cout << "expected=" << result.expected << " received=" << result.received
                  << " detail_requests=" << result.detailRequests << "\n";
        return 0;
    } catch (hresult_error const& e) {
        std::cerr << "HRESULT=" << std::hex << static_cast<unsigned>(e.code()) << " " << to_string(e.message()) << "\n";
        return 1;
    } catch (std::exception const& e) {
        std::cerr << e.what() << "\n";
        return 1;
    }
}
