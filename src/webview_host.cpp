#include "webview_host.h"
#include "core.h"

#include <objbase.h>
#include <WebView2.h>

#include <atomic>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "WebView2LoaderStatic.lib")

namespace bistulink {

namespace {

class EnvCompletedHandler final : public ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler {
public:
    using Fn = std::function<HRESULT(HRESULT, ICoreWebView2Environment*)>;
    explicit EnvCompletedHandler(Fn fn) : ref_(1), fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_ICoreWebView2CreateCoreWebView2EnvironmentCompletedHandler) {
            *ppv = this; AddRef(); return S_OK;
        }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(ref_.fetch_add(1) + 1); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = static_cast<ULONG>(ref_.fetch_sub(1) - 1);
        if (n == 0) delete this;
        return n;
    }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT hr, ICoreWebView2Environment* env) override {
        return fn_(hr, env);
    }
private:
    std::atomic<long> ref_;
    Fn fn_;
};

class CtrlCompletedHandler final : public ICoreWebView2CreateCoreWebView2ControllerCompletedHandler {
public:
    using Fn = std::function<HRESULT(HRESULT, ICoreWebView2Controller*)>;
    explicit CtrlCompletedHandler(Fn fn) : ref_(1), fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_ICoreWebView2CreateCoreWebView2ControllerCompletedHandler) {
            *ppv = this; AddRef(); return S_OK;
        }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(ref_.fetch_add(1) + 1); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = static_cast<ULONG>(ref_.fetch_sub(1) - 1);
        if (n == 0) delete this;
        return n;
    }
    HRESULT STDMETHODCALLTYPE Invoke(HRESULT hr, ICoreWebView2Controller* ctrl) override {
        return fn_(hr, ctrl);
    }
private:
    std::atomic<long> ref_;
    Fn fn_;
};

class WebMsgHandler final : public ICoreWebView2WebMessageReceivedEventHandler {
public:
    using Fn = std::function<HRESULT(ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs*)>;
    explicit WebMsgHandler(Fn fn) : ref_(1), fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_ICoreWebView2WebMessageReceivedEventHandler) {
            *ppv = this; AddRef(); return S_OK;
        }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(ref_.fetch_add(1) + 1); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = static_cast<ULONG>(ref_.fetch_sub(1) - 1);
        if (n == 0) delete this;
        return n;
    }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* sender, ICoreWebView2WebMessageReceivedEventArgs* args) override {
        return fn_(sender, args);
    }
private:
    std::atomic<long> ref_;
    Fn fn_;
};

class NavStartingHandler final : public ICoreWebView2NavigationStartingEventHandler {
public:
    using Fn = std::function<HRESULT(ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs*)>;
    explicit NavStartingHandler(Fn fn) : ref_(1), fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_ICoreWebView2NavigationStartingEventHandler) {
            *ppv = this; AddRef(); return S_OK;
        }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(ref_.fetch_add(1) + 1); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = static_cast<ULONG>(ref_.fetch_sub(1) - 1);
        if (n == 0) delete this;
        return n;
    }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* sender, ICoreWebView2NavigationStartingEventArgs* args) override {
        return fn_(sender, args);
    }
private:
    std::atomic<long> ref_;
    Fn fn_;
};

class NavCompletedHandler final : public ICoreWebView2NavigationCompletedEventHandler {
public:
    using Fn = std::function<HRESULT(ICoreWebView2*, ICoreWebView2NavigationCompletedEventArgs*)>;
    explicit NavCompletedHandler(Fn fn) : ref_(1), fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_ICoreWebView2NavigationCompletedEventHandler) {
            *ppv = this; AddRef(); return S_OK;
        }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(ref_.fetch_add(1) + 1); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = static_cast<ULONG>(ref_.fetch_sub(1) - 1);
        if (n == 0) delete this;
        return n;
    }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* sender, ICoreWebView2NavigationCompletedEventArgs* args) override {
        return fn_(sender, args);
    }
private:
    std::atomic<long> ref_;
    Fn fn_;
};

class NewWindowHandler final : public ICoreWebView2NewWindowRequestedEventHandler {
public:
    using Fn = std::function<HRESULT(ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs*)>;
    explicit NewWindowHandler(Fn fn) : ref_(1), fn_(std::move(fn)) {}
    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == IID_ICoreWebView2NewWindowRequestedEventHandler) {
            *ppv = this; AddRef(); return S_OK;
        }
        *ppv = nullptr; return E_NOINTERFACE;
    }
    ULONG STDMETHODCALLTYPE AddRef() override { return static_cast<ULONG>(ref_.fetch_add(1) + 1); }
    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = static_cast<ULONG>(ref_.fetch_sub(1) - 1);
        if (n == 0) delete this;
        return n;
    }
    HRESULT STDMETHODCALLTYPE Invoke(ICoreWebView2* sender, ICoreWebView2NewWindowRequestedEventArgs* args) override {
        return fn_(sender, args);
    }
private:
    std::atomic<long> ref_;
    Fn fn_;
};

// NavigateToString 在不同 WebView2 运行时版本中可能上报 about:blank 或 data:text/html;...
bool IsAllowedInternalDocumentUri(const wchar_t* uri_w) {
    if (!uri_w) return false;
    return (_wcsicmp(uri_w, L"about:blank") == 0) ||
           (_wcsnicmp(uri_w, L"data:text/html", 14) == 0);
}

void ApplyControllerBackground(ICoreWebView2Controller* ctrl, bool dark_mode) {
    if (!ctrl) return;
    ICoreWebView2Controller2* ctrl2 = nullptr;
    if (SUCCEEDED(ctrl->QueryInterface(IID_PPV_ARGS(&ctrl2))) && ctrl2) {
        COREWEBVIEW2_COLOR bg = dark_mode ? COREWEBVIEW2_COLOR{255, 10, 10, 10}
                                          : COREWEBVIEW2_COLOR{255, 250, 250, 250};
        ctrl2->put_DefaultBackgroundColor(bg);
        ctrl2->Release();
    }
}

void DisableExternalDrop(ICoreWebView2Controller* ctrl) {
    if (!ctrl) return;
    ICoreWebView2Controller4* ctrl4 = nullptr;
    if (SUCCEEDED(ctrl->QueryInterface(IID_PPV_ARGS(&ctrl4))) && ctrl4) {
        ctrl4->put_AllowExternalDrop(FALSE);
        ctrl4->Release();
    }
}

} // namespace

struct WebViewHost::Impl {
    HWND hwnd = nullptr;
    ICoreWebView2Environment* env = nullptr;
    ICoreWebView2Controller* controller = nullptr;
    ICoreWebView2* webview = nullptr;
    EventRegistrationToken msg_token{};
    EventRegistrationToken nav_token{};
    EventRegistrationToken nav_done_token{};
    EventRegistrationToken new_win_token{};
    bool has_msg_token = false;
    bool has_nav_token = false;
    bool has_nav_done_token = false;
    bool has_new_win_token = false;
    bool dark_mode = false;
    std::atomic<bool> allow_initial_nav{false};
    std::atomic<bool> destroyed{false};
    WebMessageCallback on_message;
    WebReadyCallback on_ready;
    std::string html_utf8;
};

WebViewHost::WebViewHost() : impl_(std::make_shared<Impl>()) {}

WebViewHost::~WebViewHost() {
    Destroy();
}

bool WebViewHost::Attach(HWND parent_hwnd,
                         const std::wstring& user_data_dir,
                         const std::string& html_utf8,
                         bool dark_mode,
                         WebMessageCallback on_message,
                         WebReadyCallback on_ready) {
    Destroy();
    impl_ = std::make_shared<Impl>();
    impl_->hwnd = parent_hwnd;
    impl_->html_utf8 = html_utf8;
    impl_->dark_mode = dark_mode;
    impl_->on_message = std::move(on_message);
    impl_->on_ready = std::move(on_ready);
    impl_->allow_initial_nav.store(false);
    impl_->destroyed.store(false);

    std::weak_ptr<Impl> weak_impl = impl_;
    auto* env_cb = new EnvCompletedHandler([weak_impl](HRESULT hr, ICoreWebView2Environment* env) -> HRESULT {
        auto impl = weak_impl.lock();
        if (!impl || impl->destroyed.load() || !IsWindow(impl->hwnd)) return S_OK;
        if (FAILED(hr) || !env) {
            if (impl->on_ready) impl->on_ready(false, "未检测到 Microsoft Edge WebView2 运行时。");
            return S_OK;
        }
        impl->env = env;
        impl->env->AddRef();

        auto* ctrl_cb = new CtrlCompletedHandler([weak_impl](HRESULT hr2, ICoreWebView2Controller* ctrl) -> HRESULT {
            auto impl2 = weak_impl.lock();
            if (!impl2 || impl2->destroyed.load() || !IsWindow(impl2->hwnd)) {
                if (ctrl) ctrl->Close();
                return S_OK;
            }
            if (FAILED(hr2) || !ctrl) {
                if (impl2->on_ready) impl2->on_ready(false, "WebView2 控制器初始化失败。");
                return S_OK;
            }
            impl2->controller = ctrl;
            impl2->controller->AddRef();

            ICoreWebView2* wv = nullptr;
            if (FAILED(ctrl->get_CoreWebView2(&wv)) || !wv) {
                if (impl2->on_ready) impl2->on_ready(false, "无法获取 WebView2 实例。");
                return S_OK;
            }
            impl2->webview = wv;

            // 锁定设置窗行为：禁右键菜单、禁缩放、禁开发者与浏览器刷新快捷键(F5/Ctrl+R)、禁宿主对象暴露、禁外部拖放
            ICoreWebView2Settings* settings = nullptr;
            if (SUCCEEDED(wv->get_Settings(&settings)) && settings) {
                settings->put_AreDefaultContextMenusEnabled(FALSE);
                settings->put_AreDevToolsEnabled(FALSE);
                settings->put_IsStatusBarEnabled(FALSE);
                settings->put_IsZoomControlEnabled(FALSE);
                settings->put_AreDefaultScriptDialogsEnabled(FALSE);
                settings->put_AreHostObjectsAllowed(FALSE);
                ICoreWebView2Settings3* settings3 = nullptr;
                if (SUCCEEDED(settings->QueryInterface(IID_PPV_ARGS(&settings3))) && settings3) {
                    settings3->put_AreBrowserAcceleratorKeysEnabled(FALSE);
                    settings3->Release();
                }
                settings->Release();
            }

            ApplyControllerBackground(ctrl, impl2->dark_mode);
            DisableExternalDrop(ctrl);

            RECT rc{};
            GetClientRect(impl2->hwnd, &rc);
            ctrl->put_Bounds(rc);
            // 先保持隐藏，让 Win32 原生 GDI 居中三角 Logo 过渡画面 0ms 呈现，待 NavigationCompleted 再无缝切入
            ctrl->put_IsVisible(FALSE);

            // 一次性初始化导航锁：仅允许启动时宿主触发的 NavigateToString (about:blank / data:text/html)，
            // 首次 NavigationCompleted 后彻底锁死，杜绝一切外部跳转或拖放 HTML
            auto* nav_cb = new NavStartingHandler([weak_impl](ICoreWebView2*, ICoreWebView2NavigationStartingEventArgs* args) -> HRESULT {
                auto impl3 = weak_impl.lock();
                if (!impl3 || impl3->destroyed.load() || !args) return S_OK;
                BOOL user_init = FALSE;
                args->get_IsUserInitiated(&user_init);
                LPWSTR uri_w = nullptr;
                bool allowed = false;
                if (SUCCEEDED(args->get_Uri(&uri_w)) && uri_w) {
                    if (!user_init && impl3->allow_initial_nav.load() && IsAllowedInternalDocumentUri(uri_w)) {
                        allowed = true;
                    }
                    CoTaskMemFree(uri_w);
                }
                if (!allowed) {
                    args->put_Cancel(TRUE);
                }
                return S_OK;
            });
            if (SUCCEEDED(wv->add_NavigationStarting(nav_cb, &impl2->nav_token))) {
                impl2->has_nav_token = true;
            }
            nav_cb->Release();

            auto* nav_done_cb = new NavCompletedHandler([weak_impl](ICoreWebView2*, ICoreWebView2NavigationCompletedEventArgs*) -> HRESULT {
                auto impl3 = weak_impl.lock();
                if (!impl3 || impl3->destroyed.load()) return S_OK;
                impl3->allow_initial_nav.store(false);
                if (impl3->controller) {
                    impl3->controller->put_IsVisible(TRUE);
                }
                return S_OK;
            });
            if (SUCCEEDED(wv->add_NavigationCompleted(nav_done_cb, &impl2->nav_done_token))) {
                impl2->has_nav_done_token = true;
            }
            nav_done_cb->Release();

            auto* new_win_cb = new NewWindowHandler([weak_impl](ICoreWebView2*, ICoreWebView2NewWindowRequestedEventArgs* args) -> HRESULT {
                auto impl3 = weak_impl.lock();
                if (!impl3 || impl3->destroyed.load() || !args) return S_OK;
                args->put_Handled(TRUE);
                return S_OK;
            });
            if (SUCCEEDED(wv->add_NewWindowRequested(new_win_cb, &impl2->new_win_token))) {
                impl2->has_new_win_token = true;
            }
            new_win_cb->Release();

            auto* msg_cb = new WebMsgHandler([weak_impl](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
                auto impl3 = weak_impl.lock();
                if (!impl3 || impl3->destroyed.load() || !args) return S_OK;
                LPWSTR src_w = nullptr;
                bool src_ok = false;
                if (SUCCEEDED(args->get_Source(&src_w)) && src_w) {
                    src_ok = IsAllowedInternalDocumentUri(src_w);
                    CoTaskMemFree(src_w);
                }
                if (!src_ok) return S_OK;

                LPWSTR json_w = nullptr;
                if (SUCCEEDED(args->get_WebMessageAsJson(&json_w)) && json_w) {
                    std::string json_u8 = WideToUtf8(json_w);
                    size_t wlen = wcslen(json_w);
                    if (wlen > 0) SecureZeroMemory(json_w, wlen * sizeof(wchar_t));
                    CoTaskMemFree(json_w);
                    if (impl3->on_message) impl3->on_message(json_u8);
                    if (!json_u8.empty()) SecureZeroMemory(&json_u8[0], json_u8.size());
                }
                return S_OK;
            });
            if (SUCCEEDED(wv->add_WebMessageReceived(msg_cb, &impl2->msg_token))) {
                impl2->has_msg_token = true;
            }
            msg_cb->Release();

            impl2->allow_initial_nav.store(true);
            std::wstring whtml = Utf8ToWide(impl2->html_utf8);
            wv->NavigateToString(whtml.c_str());

            if (impl2->on_ready) impl2->on_ready(true, "");
            return S_OK;
        });

        HRESULT hrc = env->CreateCoreWebView2Controller(impl->hwnd, ctrl_cb);
        ctrl_cb->Release();
        if (FAILED(hrc) && impl->on_ready) {
            impl->on_ready(false, "创建 WebView2 视图失败。");
        }
        return S_OK;
    });

    HRESULT hr = CreateCoreWebView2EnvironmentWithOptions(nullptr, user_data_dir.c_str(), nullptr, env_cb);
    env_cb->Release();
    return SUCCEEDED(hr);
}

void WebViewHost::SetDarkMode(bool dark_mode) {
    if (!impl_ || impl_->destroyed.load()) return;
    impl_->dark_mode = dark_mode;
    ApplyControllerBackground(impl_->controller, dark_mode);
}

void WebViewHost::ResizeToParent() {
    if (!impl_ || !impl_->controller || impl_->destroyed.load() || !IsWindow(impl_->hwnd)) return;
    RECT rc{};
    GetClientRect(impl_->hwnd, &rc);
    impl_->controller->put_Bounds(rc);
}

void WebViewHost::PostJson(const std::string& json_utf8) {
    if (!impl_ || !impl_->webview || impl_->destroyed.load()) return;
    std::wstring w = Utf8ToWide(json_utf8);
    impl_->webview->PostWebMessageAsJson(w.c_str());
}

void WebViewHost::Destroy() {
    if (!impl_) return;
    impl_->destroyed.store(true);
    impl_->allow_initial_nav.store(false);
    impl_->on_message = nullptr;
    impl_->on_ready = nullptr;
    if (impl_->webview) {
        if (impl_->has_msg_token) {
            impl_->webview->remove_WebMessageReceived(impl_->msg_token);
            impl_->has_msg_token = false;
        }
        if (impl_->has_nav_token) {
            impl_->webview->remove_NavigationStarting(impl_->nav_token);
            impl_->has_nav_token = false;
        }
        if (impl_->has_nav_done_token) {
            impl_->webview->remove_NavigationCompleted(impl_->nav_done_token);
            impl_->has_nav_done_token = false;
        }
        if (impl_->has_new_win_token) {
            impl_->webview->remove_NewWindowRequested(impl_->new_win_token);
            impl_->has_new_win_token = false;
        }
        impl_->webview->Release();
        impl_->webview = nullptr;
    }
    if (impl_->controller) {
        impl_->controller->Close();
        impl_->controller->Release();
        impl_->controller = nullptr;
    }
    if (impl_->env) {
        impl_->env->Release();
        impl_->env = nullptr;
    }
    impl_->hwnd = nullptr;
}

bool WebViewHost::IsReady() const {
    return impl_ && impl_->webview != nullptr && !impl_->destroyed.load();
}

} // namespace bistulink
