/*
 * Frida-Forge :: intercept.js  (ESM agent, bundled by frida-compile)
 * ---------------------------------------------------------------------------
 * Runs inside the target app (loaded by the embedded frida-gadget from the
 * Application's <clinit>, i.e. very early).
 *
 * Two jobs:
 *   1. Force ALL app traffic through the configured proxy.
 *   2. Disable certificate validation / pinning so the proxy's TLS cert is
 *      accepted WITHOUT installing any CA on the device.
 *
 * Timing: the gadget loads at <clinit>, which is BEFORE the Application has a
 * Context. `Java.registerClass` (used for trust-all / hostname verifier) needs
 * a writable code-cache, so we DEFER the real hook install until
 * Application.attachBaseContext() (context ready), while still landing well
 * before the app's HTTP stack (OkHttp) is built. OkHttp-specific hooks are
 * retried until the okhttp3 classes are actually loaded.
 *
 * Frida 17 removed the global `Java`; frida-compile bundles the bridge.
 * The __PROXY_HOST__ / __PROXY_PORT__ tokens are replaced by forge.py.
 * ---------------------------------------------------------------------------
 */
import Java from 'frida-java-bridge';

var PROXY_HOST = '__PROXY_HOST__';
var PROXY_PORT = parseInt('__PROXY_PORT__', 10);
var TAG = 'FridaForge';

var _Log = null;
function alog(msg) {
    try {
        if (_Log === null) _Log = Java.use('android.util.Log');
        _Log.i(TAG, '' + msg);
    } catch (e) { /* Java/Log not ready */ }
}
function log(msg) { try { console.log('[Frida-Forge] ' + msg); } catch (e) {} alog(msg); }

console.log('[Frida-Forge] script loaded -> proxy ' + PROXY_HOST + ':' + PROXY_PORT);

/* ----------------------------------------------------------------------- */
/* Individual hook installers (each guarded; safe to call when ready)       */
/* ----------------------------------------------------------------------- */
function setSystemProxy() {
    var System = Java.use('java.lang.System');
    var props = {
        'http.proxyHost': PROXY_HOST, 'http.proxyPort': '' + PROXY_PORT,
        'https.proxyHost': PROXY_HOST, 'https.proxyPort': '' + PROXY_PORT
    };
    Object.keys(props).forEach(function (k) { System.setProperty(k, props[k]); });
}

function installSslTrustAll() {
    // Replace the TrustManager set installers use with a permissive one.
    var X509TrustManager = Java.use('javax.net.ssl.X509TrustManager');
    var SSLContext = Java.use('javax.net.ssl.SSLContext');
    var TrustAll = Java.registerClass({
        name: 'com.fridaforge.TrustAllManager',
        implements: [X509TrustManager],
        methods: {
            checkClientTrusted: function () {},
            checkServerTrusted: function () {},
            getAcceptedIssuers: function () { return []; }
        }
    });
    var tms = [TrustAll.$new()];
    var init = SSLContext.init.overload(
        '[Ljavax.net.ssl.KeyManager;', '[Ljavax.net.ssl.TrustManager;',
        'java.security.SecureRandom');
    init.implementation = function (km, tm, sr) { init.call(this, km, tms, sr); };
    log('SSLContext trust-all installed');
}

function installHostnameVerifier() {
    var HttpsURLConnection = Java.use('javax.net.ssl.HttpsURLConnection');
    var HV = Java.use('javax.net.ssl.HostnameVerifier');
    var AllowAll = Java.registerClass({
        name: 'com.fridaforge.AllowAllHostnames',
        implements: [HV],
        methods: { verify: function () { return true; } }
    });
    HttpsURLConnection.setDefaultHostnameVerifier(AllowAll.$new());
    log('hostname verifier -> allow-all');
}

function installConscrypt() {
    // Platform TrustManagerImpl (Conscrypt) — the default on modern Android.
    // Method hooks only, no registerClass needed.
    ['com.android.org.conscrypt.TrustManagerImpl',
     'org.conscrypt.TrustManagerImpl'].forEach(function (cls) {
        try {
            var TMI = Java.use(cls);
            if (TMI.checkTrustedRecursive) {
                TMI.checkTrustedRecursive.implementation = function () {
                    ensureLate();
                    return Java.use('java.util.ArrayList').$new();
                };
            }
            if (TMI.verifyChain) {
                TMI.verifyChain.implementation = function (chain) { ensureLate(); return chain; };
            }
            TMI.checkServerTrusted.overloads.forEach(function (ov) {
                try {
                    ov.implementation = function () {
                        ensureLate();
                        var List = Java.use('java.util.ArrayList');
                        var res = List.$new();
                        if (arguments.length && arguments[0]) {
                            var chain = arguments[0];
                            for (var i = 0; i < chain.length; i++) res.add(chain[i]);
                        }
                        return res;
                    };
                } catch (e) {}
            });
            log(cls + ' neutralised');
        } catch (e) {}
    });
}

function installWebView() {
    try {
        var WebViewClient = Java.use('android.webkit.WebViewClient');
        WebViewClient.onReceivedSslError.implementation = function (v, h, e) { h.proceed(); };
    } catch (e) {}
}

/* OkHttp classes load lazily (when RN networking starts); retry a few times. */
var _okhttpDone = false;
function installOkHttp(attempt) {
    if (_okhttpDone) return;
    Java.perform(function () {
        var any = false;

        try {
            var Builder = Java.use('okhttp3.OkHttpClient$Builder');
            var Proxy = Java.use('java.net.Proxy');
            var ProxyType = Java.use('java.net.Proxy$Type');
            var InetSock = Java.use('java.net.InetSocketAddress');
            Builder.build.implementation = function () {
                try {
                    var addr = InetSock.$new(PROXY_HOST, PROXY_PORT);
                    this.proxy(Proxy.$new(ProxyType.HTTP.value, addr));
                } catch (e) {}
                return this.build();
            };
            any = true;
        } catch (e) {}

        try {
            var CP = Java.use('okhttp3.CertificatePinner');
            CP.check.overloads.forEach(function (ov) { ov.implementation = function () {}; });
            any = true;
        } catch (e) {}

        try {
            var OkHttpClient = Java.use('okhttp3.OkHttpClient');
            OkHttpClient.newCall.overload('okhttp3.Request').implementation = function (req) {
                try { log('OkHttp -> ' + req.url().toString()); } catch (e) {}
                return this.newCall(req);
            };
            any = true;
        } catch (e) {}

        if (any) {
            _okhttpDone = true;
            log('okhttp3 hooks installed');
        }
    });
    // No setTimeout retry: the gadget runtime does not pump timers in
    // autonomous mode. ensureLate() re-attempts on each network event instead,
    // so okhttp gets hooked as soon as its classes are loaded.
}

function installObservability() {
    try {
        var URL = Java.use('java.net.URL');
        URL.openConnection.overload().implementation = function () {
            ensureLate();
            try {
                var s = this.toString();
                if (s.indexOf('http') === 0) log('URL -> ' + s);
            } catch (e) {}
            return this.openConnection();
        };
    } catch (e) {}
}

// Install the registerClass-dependent hooks on first network activity, when the
// app Context is guaranteed ready (framework bootstrap hooks fire unreliably in
// the gadget, and the gadget runtime does not pump setTimeout).
function ensureLate() {
    if (!_late) {
        try { installLate('lazy/first-network'); } catch (e) { log('ensureLate err ' + e); }
    }
    // okhttp classes load lazily; keep retrying on each network event until hooked.
    if (!_okhttpDone) {
        try { installOkHttp(0); } catch (e) {}
    }
}

/* ----------------------------------------------------------------------- */
/* Deferred installation - split by required app lifecycle stage             */
/* ----------------------------------------------------------------------- */
// EARLY (attachBaseContext): things that only need proxy props / method hooks
// and must be in place before the HTTP stack initialises. No registerClass.
var _early = false;
function installEarly(where) {
    if (_early) return;
    _early = true;
    log('early hooks @ ' + where);
    try { setSystemProxy(); log('system proxy properties set'); } catch (e) { log('proxy err ' + e); }
    try { installConscrypt(); } catch (e) { log('conscrypt err ' + e); }
    try { installWebView(); } catch (e) {}
    try { installObservability(); } catch (e) {}
}

// LATE (onCreate): by now ActivityThread has published the Application, so
// Java.registerClass can find a writable code-cache. Deterministic - no timers,
// which the gadget's runtime does not pump reliably in autonomous mode.
// Point Frida's dynamic-DEX output at the app's own (writable) code-cache.
// The default location is denied to untrusted_app by SELinux in autonomous
// mode, which is why Java.registerClass fails with "Permission denied".
var _cacheDirSet = false;
function setClassFactoryCacheDir() {
    if (_cacheDirSet) return;
    try {
        var app = Java.use('android.app.ActivityThread').currentApplication();
        if (app) {
            var dir = app.getCodeCacheDir().getAbsolutePath();
            Java.classFactory.cacheDir = dir;
            _cacheDirSet = true;
            log('classFactory.cacheDir -> ' + dir);
        }
    } catch (e) { log('cacheDir err ' + e); }
}

var _late = false;
function installLate(where) {
    if (_late) return;
    _late = true;
    log('late hooks @ ' + where);
    setClassFactoryCacheDir();
    try { installSslTrustAll(); } catch (e) { log('trust-all err ' + e); }
    try { installHostnameVerifier(); } catch (e) { log('hv err ' + e); }
    try { installOkHttp(0); } catch (e) { log('okhttp err ' + e); }
}

Java.perform(function () {
    try { setSystemProxy(); } catch (e) {}
    var armed = false;

    // EARLY: Application.attachBaseContext (before the HTTP stack initialises).
    try {
        var App = Java.use('android.app.Application');
        App.attachBaseContext.implementation = function (ctx) {
            this.attachBaseContext(ctx);
            try { installEarly('attachBaseContext'); } catch (e) { log('abc err ' + e); }
        };
        armed = true;
    } catch (e) { log('attachBaseContext arm err ' + e); }

    // LATE: Instrumentation.callApplicationOnCreate is invoked by ActivityThread
    // AFTER it publishes the Application (currentApplication() set), so
    // Java.registerClass gets a writable code-cache. A framework method that
    // always runs - independent of whether the app calls super.onCreate().
    try {
        var Instr = Java.use('android.app.Instrumentation');
        Instr.callApplicationOnCreate.implementation = function (app) {
            try { installEarly('callApplicationOnCreate'); } catch (e) {}
            try { installLate('callApplicationOnCreate'); } catch (e) { log('late err ' + e); }
            return this.callApplicationOnCreate(app);
        };
        armed = true;
    } catch (e) { log('instrumentation arm err ' + e); }

    if (armed) {
        log('lifecycle hooks armed');
    } else {
        log('arm failed; installing inline');
        installEarly('inline');
        installLate('inline');
    }
});
