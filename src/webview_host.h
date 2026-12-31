#pragma once

#define WIN32_LEAN_AND_MEAN
#define NOMINMAX

#include <windows.h>
#include <functional>
#include <memory>
#include <string>

namespace bistulink {

using WebMessageCallback = std::function<void(const std::string& json_utf8)>;
using WebReadyCallback = std::function<void(bool ok, const std::string& err_msg)>;

class WebViewHost {
public:
    WebViewHost();
    ~WebViewHost();

    WebViewHost(const WebViewHost&) = delete;
    WebViewHost& operator=(const WebViewHost&) = delete;

    bool Attach(HWND parent_hwnd,
                const std::wstring& user_data_dir,
                const std::string& html_utf8,
                bool dark_mode,
                WebMessageCallback on_message,
                WebReadyCallback on_ready);

    void SetDarkMode(bool dark_mode);
    void ResizeToParent();
    void PostJson(const std::string& json_utf8);
    void Destroy();
    bool IsReady() const;

private:
    struct Impl;
    std::shared_ptr<Impl> impl_;
};

} // namespace bistulink
