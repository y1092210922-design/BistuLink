#include "webview_host.h"
#include "core.h"

#include <objbase.h>
#include <WebView2.h>

#include <atomic>

#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "WebView2LoaderStatic.lib")

namespace bistulink {

namespace {

template <typename Interface, typename Fn>
class ComHandler final : public Interface {
public:
    explicit ComHandler(Fn fn) : ref_count_(1), fn_(std::move(fn)) {}

    HRESULT STDMETHODCALLTYPE QueryInterface(REFIID riid, void** ppv) override {
        if (!ppv) return E_POINTER;
        if (riid == IID_IUnknown || riid == __uuidof(Interface)) {
            *ppv = static_cast<Interface*>(this);
            AddRef();
            return S_OK;
        }
        *ppv = nullptr;
        return E_NOINTERFACE;
    }

    ULONG STDMETHODCALLTYPE AddRef() override {
        return static_cast<ULONG>(ref_count_.fetch_add(1) + 1);
    }

    ULONG STDMETHODCALLTYPE Release() override {
        ULONG n = static_cast<ULONG>(ref_count_.fetch_sub(1) - 1);
        if (n == 0) delete this;
        return n;
    }

    template <typename... Args>
    HRESULT InvokeImpl(Args... args) {
        return fn_(args...);
    }

private:
    std::atomic<long> ref_count_;
    Fn fn_;
};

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

} // namespace

struct WebViewHost::Impl {
    HWND hwnd = nullptr;
    ICoreWebView2Environment* env = nullptr;
    ICoreWebView2Controller* controller = nullptr;
    ICoreWebView2* webview = nullptr;
    EventRegistrationToken msg_token{};
    bool has_msg_token = false;
    bool destroyed = false;
    WebMessageCallback on_message;
    WebReadyCallback on_ready;
    std::string html_utf8;
};

WebViewHost::WebViewHost() : impl_(new Impl()) {}

WebViewHost::~WebViewHost() {
    Destroy();
    delete impl_;
    impl_ = nullptr;
}

bool WebViewHost::Attach(HWND parent_hwnd,
                         const std::wstring& user_data_dir,
                         const std::string& html_utf8,
                         WebMessageCallback on_message,
                         WebReadyCallback on_ready) {
    Destroy();
    impl_->hwnd = parent_hwnd;
    impl_->html_utf8 = html_utf8;
    impl_->on_message = std::move(on_message);
    impl_->on_ready = std::move(on_ready);
    impl_->destroyed = false;

    auto* impl = impl_;
    auto* env_cb = new EnvCompletedHandler([impl](HRESULT hr, ICoreWebView2Environment* env) -> HRESULT {
        if (impl->destroyed || !IsWindow(impl->hwnd)) return S_OK;
        if (FAILED(hr) || !env) {
            if (impl->on_ready) impl->on_ready(false, "未检测到 Microsoft Edge WebView2 运行时。");
            return S_OK;
        }
        impl->env = env;
        impl->env->AddRef();

        auto* ctrl_cb = new CtrlCompletedHandler([impl](HRESULT hr2, ICoreWebView2Controller* ctrl) -> HRESULT {
            if (impl->destroyed || !IsWindow(impl->hwnd)) {
                if (ctrl) ctrl->Close();
                return S_OK;
            }
            if (FAILED(hr2) || !ctrl) {
                if (impl->on_ready) impl->on_ready(false, "WebView2 控制器初始化失败。");
                return S_OK;
            }
            impl->controller = ctrl;
            impl->controller->AddRef();

            ICoreWebView2* wv = nullptr;
            if (FAILED(ctrl->get_CoreWebView2(&wv)) || !wv) {
                if (impl->on_ready) impl->on_ready(false, "无法获取 WebView2 实例。");
                return S_OK;
            }
            impl->webview = wv;

            // 锁定设置窗行为：禁右键菜单、禁缩放与开发者快捷键，像真正的原生桌面软件
            ICoreWebView2Settings* settings = nullptr;
            if (SUCCEEDED(wv->get_Settings(&settings)) && settings) {
                settings->put_AreDefaultContextMenusEnabled(FALSE);
                settings->put_AreDevToolsEnabled(FALSE);
                settings->put_IsStatusBarEnabled(FALSE);
                settings->put_IsZoomControlEnabled(FALSE);
                settings->put_AreDefaultScriptDialogsEnabled(FALSE);
                settings->Release();
            }

            // 设为 #FAFAFA 匹配 #14 画布，彻底避免加载白闪
            ICoreWebView2Controller2* ctrl2 = nullptr;
            if (SUCCEEDED(ctrl->QueryInterface(IID_PPV_ARGS(&ctrl2))) && ctrl2) {
                COREWEBVIEW2_COLOR bg{255, 250, 250, 250};
                ctrl2->put_DefaultBackgroundColor(bg);
                ctrl2->Release();
            }

            RECT rc{};
            GetClientRect(impl->hwnd, &rc);
            ctrl->put_Bounds(rc);
            ctrl->put_IsVisible(TRUE);

            auto* msg_cb = new WebMsgHandler([impl](ICoreWebView2*, ICoreWebView2WebMessageReceivedEventArgs* args) -> HRESULT {
                if (impl->destroyed || !args) return S_OK;
                LPWSTR json_w = nullptr;
                if (SUCCEEDED(args->get_WebMessageAsJson(&json_w)) && json_w) {
                    std::string json_u8 = WideToUtf8(json_w);
                    CoTaskMemFree(json_w);
                    if (impl->on_message) impl->on_message(json_u8);
                }
                return S_OK;
            });
            if (SUCCEEDED(wv->add_WebMessageReceived(msg_cb, &impl->msg_token))) {
                impl->has_msg_token = true;
            }
            msg_cb->Release();

            std::wstring whtml = Utf8ToWide(impl->html_utf8);
            wv->NavigateToString(whtml.c_str());

            if (impl->on_ready) impl->on_ready(true, "");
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

void WebViewHost::ResizeToParent() {
    if (!impl_ || !impl_->controller || !IsWindow(impl_->hwnd)) return;
    RECT rc{};
    GetClientRect(impl_->hwnd, &rc);
    impl_->controller->put_Bounds(rc);
}

void WebViewHost::PostJson(const std::string& json_utf8) {
    if (!impl_ || !impl_->webview || impl_->destroyed) return;
    std::wstring w = Utf8ToWide(json_utf8);
    impl_->webview->PostWebMessageAsJson(w.c_str());
}

void WebViewHost::Destroy() {
    if (!impl_) return;
    impl_->destroyed = true;
    if (impl_->webview) {
        if (impl_->has_msg_token) {
            impl_->webview->remove_WebMessageReceived(impl_->msg_token);
            impl_->has_msg_token = false;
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
    return impl_ && impl_->webview != nullptr && !impl_->destroyed;
}

} // namespace bistulink
