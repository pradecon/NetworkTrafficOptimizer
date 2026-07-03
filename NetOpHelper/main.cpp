// main.cpp - NetOpHelper CLI
//
// Build (qmake):
//   QT += core
//   CONFIG += console c++17
//   CONFIG -= app_bundle
//   SOURCES += main.cpp net.cpp
//   HEADERS += net.h
//
// Run (needs CAP_NET_ADMIN; easiest: sudo):
//   sudo ./NetOpHelper --wan default --ifb ifb0 --down 95 --up 9 --preset balanced --mode classed \
//     --ports "udp:3074=high,udp:27015=high,udp:3478=high,tcp:443=normal,tcp:80=bulk" --apply
//
// Notes:
// - `--class "high=10%,normal=80%,bulk=10%"` is supported and is used in HTB mode.
// - `--mode cake` -> SimpleCake (CAKE)
// - `--mode classed|htb` -> HierarchicalHtb (HTB + fq_codel + optional flower rules)

#include <QCoreApplication>
#include <QCommandLineParser>
#include <QTextStream>
#include <QStringList>
#include <QSet>

#include "net.h"
#include "appblock.h"

static QTextStream qout(stdout);
static QTextStream qerr(stderr);

static QString norm(const QString& s) {
    return s.trimmed().toLower();
}

static bool parsePreset(const QString& s, QosPreset* out, QString* err)
{
    const QString v = norm(s);
    if (v == "balanced" || v == "bal") { *out = QosPreset::Balanced; return true; }
    if (v == "gaming" || v == "latency" || v == "lowlat" || v == "lowl" || v == "ping") {
        *out = QosPreset::LatencyGaming; return true;
    }
    if (v == "download" || v == "dl" || v == "throughput" || v == "max") {
        *out = QosPreset::DownloadMax; return true;
    }
    if (err) *err = "Unknown preset: '" + s + "'. Use: balanced | gaming | download";
    return false;
}

static bool parseMode(const QString& s, QosMode* out, QString* err)
{
    const QString v = norm(s);
    if (v == "cake" || v == "simple" || v == "simplecake") { *out = QosMode::SimpleCake; return true; }
    if (v == "classed" || v == "htb" || v == "hier" || v == "hierarchical" || v == "hierarchicalhtb") {
        *out = QosMode::HierarchicalHtb; return true;
    }
    if (err) *err = "Unknown mode: '" + s + "'. Use: cake | classed";
    return false;
}

static bool parseQosClass(const QString& s, QosClass* out, QString* err)
{
    const QString v = norm(s);
    if (v == "high" || v == "prio" || v == "priority") { *out = QosClass::High; return true; }
    if (v == "normal" || v == "default") { *out = QosClass::Normal; return true; }
    if (v == "bulk" || v == "low" || v == "background") { *out = QosClass::Bulk; return true; }
    if (err) *err = "Unknown class: '" + s + "'. Use: high | normal | bulk";
    return false;
}

static bool parsePorts(const QString& portsSpec, QList<PortRule>* outRules, QString* err)
{
    outRules->clear();
    const QString spec = portsSpec.trimmed();
    if (spec.isEmpty()) return true;

    // format: "udp:3074=high,tcp:80=bulk"
    const QStringList items = spec.split(',', Qt::SkipEmptyParts);

    // Optional dedup: proto+port+class
    QSet<QString> seen;

    for (QString item : items) {
        item = item.trimmed();
        if (item.isEmpty()) continue;

        const int eq = item.indexOf('=');
        if (eq <= 0 || eq >= item.size() - 1) {
            if (err) *err = "Bad ports entry (missing '='): " + item;
            return false;
        }
        const QString left = item.left(eq).trimmed();
        const QString clsS = item.mid(eq + 1).trimmed();

        const int colon = left.indexOf(':');
        if (colon <= 0 || colon >= left.size() - 1) {
            if (err) *err = "Bad ports entry (missing 'proto:port'): " + item;
            return false;
        }

        const QString protoS = norm(left.left(colon));
        const QString portS  = left.mid(colon + 1).trimmed();

        bool okPort = false;
        const int port = portS.toInt(&okPort);
        if (!okPort || port < 1 || port > 65535) {
            if (err) *err = "Bad port number: " + portS + " (in '" + item + "')";
            return false;
        }

        L4Proto proto;
        if (protoS == "tcp") proto = L4Proto::TCP;
        else if (protoS == "udp") proto = L4Proto::UDP;
        else {
            if (err) *err = "Unknown proto: '" + protoS + "' (use tcp or udp) in '" + item + "'";
            return false;
        }

        QosClass qc;
        QString e;
        if (!parseQosClass(clsS, &qc, &e)) {
            if (err) *err = e + " (in '" + item + "')";
            return false;
        }

        const QString key = QString("%1:%2=%3")
                                .arg(proto == L4Proto::TCP ? "tcp" : "udp")
                                .arg(port)
                                .arg((int)qc);
        if (seen.contains(key)) continue;
        seen.insert(key);

        PortRule r;
        r.proto = proto;
        r.port  = (quint16)port;
        r.cls   = qc;
        outRules->push_back(r);
    }

    return true;
}

static bool parsePercentToken(const QString& raw, int* out, QString* err)
{
    QString t = raw.trimmed();
    if (t.endsWith('%')) t.chop(1);
    bool ok = false;
    int v = t.toInt(&ok);
    if (!ok || v < 0 || v > 100) {
        if (err) *err = "Bad percentage value: '" + raw + "' (expected 0..100 or 0..100%)";
        return false;
    }
    *out = v;
    return true;
}

// Parses: "high=10%,normal=80%,bulk=10%"
// Accepts any order, requires all 3 keys.
// Requires total == 100.
static bool parseClassWeights(const QString& spec, int* highPct, int* normalPct, int* bulkPct, QString* err)
{
    const QString s = spec.trimmed();
    if (s.isEmpty()) return true; // means "not provided"

    bool haveH=false, haveN=false, haveB=false;
    int h=0, n=0, b=0;

    const QStringList items = s.split(',', Qt::SkipEmptyParts);
    for (QString item : items) {
        item = item.trimmed();
        if (item.isEmpty()) continue;

        const int eq = item.indexOf('=');
        if (eq <= 0 || eq >= item.size() - 1) {
            if (err) *err = "Bad --class entry (expected key=value): " + item;
            return false;
        }

        const QString key = norm(item.left(eq));
        const QString val = item.mid(eq + 1).trimmed();

        int pct=0;
        QString e;
        if (!parsePercentToken(val, &pct, &e)) {
            if (err) *err = e + " (in '" + item + "')";
            return false;
        }

        if (key == "high") { h = pct; haveH = true; }
        else if (key == "normal") { n = pct; haveN = true; }
        else if (key == "bulk") { b = pct; haveB = true; }
        else {
            if (err) *err = "Unknown --class key: '" + key + "' (use high, normal, bulk)";
            return false;
        }
    }

    if (!haveH || !haveN || !haveB) {
        if (err) *err = "Missing in --class. Required: high,normal,bulk (e.g. high=10%,normal=80%,bulk=10%)";
        return false;
    }

    const int total = h + n + b;
    if (total != 100) {
        if (err) *err = QString("Bad --class total: %1 (must be exactly 100)").arg(total);
        return false;
    }

    *highPct = h;
    *normalPct = n;
    *bulkPct = b;
    return true;
}

static void printStatus(const QosStatus& st, const QString& wanArg)
{
    qout << "QoS status\n";
    qout << "  WAN: " << wanArg << "\n";
    qout << "  Resolved WAN: " << st.resolvedWanIf << "\n";
    qout << "  IFB: " << st.resolvedIfbIf << " (present=" << (st.ifbPresent ? "yes" : "no") << ")\n\n";

    qout << "WAN root present: " << (st.wanRootPresent ? "yes" : "no")
         << " kind=" << (st.wanRootKind.isEmpty() ? "(none)" : st.wanRootKind)
         << " rate=0 Mbit\n";
    qout << "IFB root present: " << (st.ifbRootPresent ? "yes" : "no")
         << " kind=" << (st.ifbRootKind.isEmpty() ? "(none)" : st.ifbRootKind)
         << " rate=0 Mbit\n";
    qout << "Ingress installed: " << (st.ingressInstalled ? "yes" : "no")
         << " redirectToIfb: " << (st.redirectToIfb ? "yes" : "no") << "\n\n";

    if (st.modeGuessKnown) {
        qout << "Mode guess: " << (st.modeGuess == QosMode::SimpleCake ? "SimpleCake" : "HierarchicalHtb") << "\n";
    } else {
        qout << "Mode guess: (unknown)\n";
    }
    if (st.presetGuessKnown) {
        const char* p0 =
            (st.presetGuess == QosPreset::LatencyGaming) ? "LatencyGaming" :
                (st.presetGuess == QosPreset::DownloadMax)   ? "DownloadMax"   : "Balanced";
        qout << "Preset guess: " << p0 << "\n";
    } else {
        qout << "Preset guess: (unknown)\n";
    }

    qout << "\n--- tc qdisc WAN ---\n" << st.wanQdiscRaw;
    qout << "\n--- tc qdisc IFB ---\n" << st.ifbQdiscRaw;
    qout << "\n--- tc class WAN ---\n" << st.wanClassRaw;
    qout << "\n--- tc class IFB ---\n" << st.ifbClassRaw;
    qout << "\n--- tc filter WAN parent ffff: ---\n" << st.wanIngressFilterRaw;
    if (!st.ifbClassFilterRaw.trimmed().isEmpty())
        qout << "\n--- tc filter IFB ---\n" << st.ifbClassFilterRaw;

    qout.flush();
}

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    QCoreApplication::setApplicationName("NetOpHelper");
#ifdef NETOPHELPER_VERSION
    QCoreApplication::setApplicationVersion(QStringLiteral(NETOPHELPER_VERSION));
#else
    QCoreApplication::setApplicationVersion("1.0.0");
#endif

    QCommandLineParser p;
    p.setApplicationDescription("NetOpHelper - Linux network helper for QoS and app blocking");
    p.addHelpOption();
    p.addVersionOption();

    // QoS actions
    QCommandLineOption optApply(QStringList{"apply"}, "Apply QoS according to provided parameters.");
    QCommandLineOption optClear(QStringList{"clear"}, "Clear QoS (best-effort delete qdiscs).");
    QCommandLineOption optStatus(QStringList{"status"}, "Show QoS status via netlink dumps.");
    p.addOption(optApply);
    p.addOption(optClear);
    p.addOption(optStatus);

    // App-block actions
    QCommandLineOption optAppBlockAdd(QStringList{"app-block-add"},
                                      "Add/update an app internet block rule. Use with --app-name and optionally --pids.");
    QCommandLineOption optAppBlockRemove(QStringList{"app-block-remove"},
                                         "Remove an app internet block rule. Use with --app-name.");
    QCommandLineOption optAppBlockClear(QStringList{"app-block-clear"},
                                        "Clear all NetOptimizer app-block rules and runtime state.");
    QCommandLineOption optAppBlockStatus(QStringList{"app-block-status"},
                                         "Show app-block status.");
    QCommandLineOption optAppName(QStringList{"app-name"},
                                  "Application name/key for app blocking, e.g. firefox.", "name");
    QCommandLineOption optAppPids(QStringList{"pids"},
                                  "Comma-separated PID list to move into the app-block cgroup.", "pid-list", "");
    QCommandLineOption optAppBlockMode(QStringList{"app-block-mode"},
                                       "App-block mode: block | lan", "mode", "block");
    QCommandLineOption optJson(QStringList{"json"}, "Use JSON output where supported.");
    p.addOption(optAppBlockAdd);
    p.addOption(optAppBlockRemove);
    p.addOption(optAppBlockClear);
    p.addOption(optAppBlockStatus);
    p.addOption(optAppName);
    p.addOption(optAppPids);
    p.addOption(optAppBlockMode);
    p.addOption(optJson);

    // Common args
    QCommandLineOption optWan(QStringList{"wan"}, "WAN interface name, or 'default'.", "ifname", "default");
    QCommandLineOption optIfb(QStringList{"ifb"}, "IFB interface name.", "ifname", "ifb0");
    QCommandLineOption optDown(QStringList{"down"}, "Download bandwidth in Mbit/s (decimal).", "mbit");
    QCommandLineOption optUp(QStringList{"up"}, "Upload bandwidth in Mbit/s (decimal).", "mbit");
    QCommandLineOption optPreset(QStringList{"preset"}, "Preset: balanced | gaming | download", "name", "balanced");
    QCommandLineOption optMode(QStringList{"mode"}, "Mode: classed | cake", "name", "classed");
    QCommandLineOption optPorts(QStringList{"ports"}, "Port rules: \"udp:3074=high,tcp:80=bulk,...\"", "spec", "");
    QCommandLineOption optClass(QStringList{"class"}, "Class weights string: "
                                                      "\"high=10%,normal=80%,bulk=10%\"",
                                "spec", "");
    QCommandLineOption optNoModprobe(QStringList{"no-modprobe"}, "Do NOT auto-load kernel modules via modprobe.");
    p.addOption(optWan);
    p.addOption(optIfb);
    p.addOption(optDown);
    p.addOption(optUp);
    p.addOption(optPreset);
    p.addOption(optMode);
    p.addOption(optPorts);
    p.addOption(optClass);
    p.addOption(optNoModprobe);

    p.process(app);

    const bool doApply  = p.isSet(optApply);
    const bool doClear  = p.isSet(optClear);
    const bool doStatus = p.isSet(optStatus);

    const bool doAppBlockAdd    = p.isSet(optAppBlockAdd);
    const bool doAppBlockRemove = p.isSet(optAppBlockRemove);
    const bool doAppBlockClear  = p.isSet(optAppBlockClear);
    const bool doAppBlockStatus = p.isSet(optAppBlockStatus);

    if (!doApply && !doClear && !doStatus &&
        !doAppBlockAdd && !doAppBlockRemove && !doAppBlockClear && !doAppBlockStatus) {
        qerr << "No action given. Use one of: --apply, --clear, --status, "
             << "--app-block-add, --app-block-remove, --app-block-clear, --app-block-status\n";
        qerr << "Try: " << QCoreApplication::applicationName() << " --help\n";
        return 2;
    }

    QosConfig cfg;
    cfg.wanIf = p.value(optWan).trimmed();
    cfg.ifbIf = p.value(optIfb).trimmed();
    cfg.autoLoadKernelModules = !p.isSet(optNoModprobe);

    // Preset + mode
    {
        QString e;
        if (!parsePreset(p.value(optPreset), &cfg.preset, &e)) {
            qerr << e << "\n";
            return 2;
        }
        if (!parseMode(p.value(optMode), &cfg.mode, &e)) {
            qerr << e << "\n";
            return 2;
        }
    }

    // Down/Up only required for --apply
    if (doApply) {
        bool okD=false, okU=false;
        cfg.downMbit = p.value(optDown).toDouble(&okD);
        cfg.upMbit   = p.value(optUp).toDouble(&okU);
        if (!okD || !okU || cfg.downMbit <= 0.0 || cfg.upMbit <= 0.0) {
            qerr << "For --apply you must provide valid --down and --up (Mbit/s).\n";
            return 2;
        }
    }

    // Parse ports
    QList<PortRule> rules;
    {
        QString e;
        if (!parsePorts(p.value(optPorts), &rules, &e)) {
            qerr << e << "\n";
            return 2;
        }
    }

    // Parse --class weights into cfg (used by HTB path in net.cpp)
    {
        const QString classSpec = p.value(optClass);
        QString e;
        int h = cfg.highPct, n = cfg.normalPct, b = cfg.bulkPct;
        if (!parseClassWeights(classSpec, &h, &n, &b, &e)) {
            qerr << e << "\n";
            return 2;
        }
        if (!classSpec.trimmed().isEmpty()) {
            cfg.weightsProvided = true;
            cfg.highPct = h;
            cfg.normalPct = n;
            cfg.bulkPct = b;
        }
    }

    // Execute
    QString err;

    // App-block actions are independent from QoS actions. They intentionally live in
    // NetOpHelper because they need privileged kernel/network operations.
    if (doAppBlockAdd) {
        AppBlockAddConfig acfg;
        acfg.appName = p.value(optAppName).trimmed();

        QString e;
        if (!parseAppBlockMode(p.value(optAppBlockMode), &acfg.mode, &e)) {
            qerr << e << "\n";
            return 2;
        }

        const QStringList pidTokens = p.value(optAppPids).split(',', Qt::SkipEmptyParts);
        for (QString token : pidTokens) {
            token = token.trimmed();
            bool ok = false;
            const qint64 pid = token.toLongLong(&ok);
            if (!ok || pid <= 1) {
                qerr << "Bad PID in --pids: " << token << "\n";
                return 2;
            }
            acfg.pids.push_back(pid);
        }

        QString info;
        if (!appBlockAdd(acfg, &info, &err)) {
            qerr << "App block add failed:\n" << err << "\n";
            return 1;
        }
        qout << info;
    }

    if (doAppBlockRemove) {
        const QString appName = p.value(optAppName).trimmed();
        if (appName.isEmpty()) {
            qerr << "For --app-block-remove you must provide --app-name.\n";
            return 2;
        }
        QString info;
        if (!appBlockRemove(appName, &info, &err)) {
            qerr << "App block remove failed:\n" << err << "\n";
            return 1;
        }
        qout << info;
    }

    if (doAppBlockClear) {
        QString info;
        if (!appBlockClear(&info, &err)) {
            qerr << "App block clear failed:\n" << err << "\n";
            return 1;
        }
        qout << info;
    }

    if (doAppBlockStatus) {
        QString text;
        const bool ok = p.isSet(optJson)
                            ? appBlockStatusJson(&text, &err)
                            : appBlockStatusText(&text, &err);
        if (!ok) {
            qerr << "App block status failed:\n" << err << "\n";
            return 1;
        }
        qout << text;
        if (!text.endsWith('\n')) qout << "\n";
    }

    if (doClear) {
        if (!clearQos(cfg, &err)) {
            qerr << "Clear QoS failed:\n" << err << "\n";
            return 1;
        }
        qout << "Cleared QoS.\n";
    }

    if (doApply) {
        if (!applyQos(cfg, rules, &err)) {
            qerr << "Apply QoS failed:\n" << err << "\n";
            return 1;
        }
        qout << "Applied QoS.\n";
    }

    if (doStatus) {
        QosStatus st;
        if (!queryQosStatus(cfg, &st, &err)) {
            qerr << "Status failed:\n" << err << "\n";
            return 1;
        }
        printStatus(st, cfg.wanIf);
    }

    return 0;
}
