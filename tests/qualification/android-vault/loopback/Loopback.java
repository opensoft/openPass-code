package one.opensoft.openpass.webviewtest;

import android.app.Activity;
import android.net.Uri;
import android.os.Build;
import android.os.Bundle;
import android.webkit.WebResourceRequest;
import android.webkit.WebResourceResponse;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import java.io.ByteArrayInputStream;

// A disposable test shell for one loopback vault. No native device keys or account.
public final class Loopback extends Activity {
    @Override protected void onCreate(Bundle state) {
        super.onCreate(state);
        if (!Build.HARDWARE.startsWith("ranchu")) {
            finish();
            return;
        }
        WebView.setWebContentsDebuggingEnabled(true);
        WebView view = new WebView(this);
        view.getSettings().setAllowFileAccess(false);
        view.getSettings().setAllowContentAccess(false);
        view.getSettings().setJavaScriptEnabled(true);
        view.getSettings().setDomStorageEnabled(true);
        view.setWebViewClient(new WebViewClient() {
            private boolean permitted(Uri uri) {
                return "https".equals(uri.getScheme()) && "127.0.0.1".equals(uri.getHost())
                    && uri.getPort() == Fixture.PORT && uri.getUserInfo() == null;
            }
            @Override public boolean shouldOverrideUrlLoading(WebView browser, WebResourceRequest request) {
                return !permitted(request.getUrl());
            }
            @Override public WebResourceResponse shouldInterceptRequest(WebView browser, WebResourceRequest request) {
                if (permitted(request.getUrl())) return null;
                return new WebResourceResponse("text/plain", "utf-8", 403, "Outside fixture", null,
                    new ByteArrayInputStream(new byte[0]));
            }
        });
        setContentView(view);
        view.loadUrl("https://127.0.0.1:" + Fixture.PORT + "/");
    }
}
