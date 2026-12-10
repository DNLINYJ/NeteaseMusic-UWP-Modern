// Targeted protocol activation prevents tests from opening the user's original install.
#include <winrt/Windows.Foundation.h>
#include <winrt/Windows.System.h>
#include <iostream>

int wmain(int argc, wchar_t** argv) {
    try {
        winrt::init_apartment(winrt::apartment_type::multi_threaded);
        winrt::Windows::System::LauncherOptions options;
        options.TargetApplicationPackageFamilyName(L"1F8B0F94.122165AE053F.RebuildTest_yc15719j0dst8");
        const auto uri = argc > 1 ? argv[1] : L"orpheus://playlist/5027615630";
        if (!std::wstring_view(uri).starts_with(L"orpheus://playlist/") &&
            std::wstring_view(uri) != L"orpheus://comment?threadId=R_SO_4_186016")
            return 2;
        bool launched =
            winrt::Windows::System::Launcher::LaunchUriAsync(winrt::Windows::Foundation::Uri(uri), options).get();
        std::cout << "targeted_protocol_activation=" << launched << "\n";
        return launched ? 0 : 1;
    } catch (winrt::hresult_error const& error) {
        std::cerr << "activation_hresult=" << std::hex << static_cast<unsigned>(error.code()) << "\n";
        return 1;
    }
}
