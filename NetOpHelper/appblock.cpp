// appblock.cpp - cgroup v2 + nftables app blocking for NetOpHelper

#include "appblock.h"

#include <QCryptographicHash>
#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QRegularExpression>
#include <QStandardPaths>
#include <QTextStream>

#include <cerrno>
#include <cstring>
#include <unistd.h>

namespace {

constexpr const char* kRunDir = "/run/netoptimizer";
constexpr const char* kStateFile = "/run/netoptimizer/appblock_state.json";
constexpr const char* kCgroupRoot = "/sys/fs/cgroup";
constexpr const char* kNftFamily = "inet";
constexpr const char* kNftTable = "netoptimizer";
constexpr const char* kNftChain = "app_output";

QString modeToString(AppBlockMode mode)
{
    return mode == AppBlockMode::AllowLanOnly ? QStringLiteral("lan") : QStringLiteral("block");
}

AppBlockMode modeFromString(const QString& s)
{
    const QString v = s.trimmed().toLower();
    return (v == QLatin1String("lan") || v == QLatin1String("allow-lan") || v == QLatin1String("allow_lan"))
               ? AppBlockMode::AllowLanOnly
               : AppBlockMode::BlockInternet;
}

QString jsonEscapeForNftString(QString s)
{
    s.replace('\\', "\\\\");
    s.replace('"', "\\\"");
    return s;
}

QString sanitizedBaseName(const QString& appName)
{
    QString base = appName.trimmed().toLower();
    base.replace(QRegularExpression(QStringLiteral("[^a-z0-9_.-]+")), QStringLiteral("_"));
    base.replace(QRegularExpression(QStringLiteral("_+")), QStringLiteral("_"));
    base = base.trimmed();
    while (base.startsWith('_') || base.startsWith('.') || base.startsWith('-')) base.remove(0, 1);
    while (base.endsWith('_') || base.endsWith('.') || base.endsWith('-')) base.chop(1);
    if (base.isEmpty()) base = QStringLiteral("app");
    return base.left(48);
}

QString safeNameForApp(const QString& appName)
{
    const QByteArray hash = QCryptographicHash::hash(appName.trimmed().toUtf8(), QCryptographicHash::Sha1).toHex().left(8);
    return sanitizedBaseName(appName) + QStringLiteral("-") + QString::fromLatin1(hash);
}

QString cgroupRelPathForSafeName(const QString& safeName)
{
    return QStringLiteral("netoptimizer/apps/") + safeName;
}

QString cgroupAbsPathForRelPath(const QString& relPath)
{
    return QString::fromLatin1(kCgroupRoot) + QStringLiteral("/") + relPath;
}

bool requireRootForWrite(QString* errorOut)
{
    if (::geteuid() == 0) return true;
    if (errorOut) *errorOut = QStringLiteral("App blocking needs root/CAP_NET_ADMIN. Run NetOpHelper through sudo/pkexec.");
    return false;
}

bool ensureRuntimeDir(QString* errorOut)
{
    QDir d(QString::fromLatin1(kRunDir));
    if (d.exists()) return true;
    if (QDir().mkpath(QString::fromLatin1(kRunDir))) return true;
    if (errorOut) *errorOut = QStringLiteral("Could not create %1").arg(QString::fromLatin1(kRunDir));
    return false;
}

bool cgroupV2Mounted(QString* errorOut)
{
    const QString controllers = QStringLiteral("%1/cgroup.controllers").arg(QString::fromLatin1(kCgroupRoot));
    if (QFileInfo::exists(controllers)) return true;
    if (errorOut) {
        *errorOut = QStringLiteral("cgroup v2 does not appear to be mounted at %1 (missing cgroup.controllers).")
        .arg(QString::fromLatin1(kCgroupRoot));
    }
    return false;
}

bool ensureCgroupPath(const QString& relPath, QString* errorOut)
{
    if (!cgroupV2Mounted(errorOut)) return false;

    const QString abs = cgroupAbsPathForRelPath(relPath);
    if (QDir(abs).exists()) return true;
    if (QDir().mkpath(abs)) return true;

    if (errorOut) *errorOut = QStringLiteral("Could not create cgroup: %1").arg(abs);
    return false;
}

QList<qint64> readPidListFile(const QString& path)
{
    QList<qint64> pids;
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) return pids;
    while (!f.atEnd()) {
        const QByteArray line = f.readLine().trimmed();
        bool ok = false;
        const qint64 pid = QString::fromLatin1(line).toLongLong(&ok);
        if (ok && pid > 0) pids.push_back(pid);
    }
    return pids;
}

QList<qint64> cgroupCurrentPids(const QString& relPath)
{
    return readPidListFile(cgroupAbsPathForRelPath(relPath) + QStringLiteral("/cgroup.procs"));
}

bool movePidToCgroup(qint64 pid, const QString& relPath, QString* errorOut)
{
    if (pid <= 1) {
        if (errorOut) *errorOut = QStringLiteral("Refusing to move invalid/system PID %1.").arg(pid);
        return false;
    }

    const QString procPath = QStringLiteral("/proc/%1").arg(pid);
    if (!QFileInfo::exists(procPath)) {
        if (errorOut) *errorOut = QStringLiteral("PID %1 does not exist.").arg(pid);
        return false;
    }

    const QString procsFile = cgroupAbsPathForRelPath(relPath) + QStringLiteral("/cgroup.procs");
    QFile f(procsFile);
    if (!f.open(QIODevice::WriteOnly | QIODevice::Text)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Could not open %1 for writing: %2")
            .arg(procsFile, f.errorString());
        }
        return false;
    }

    const QByteArray data = QByteArray::number(pid) + '\n';
    if (f.write(data) != data.size()) {
        if (errorOut) {
            *errorOut = QStringLiteral("Could not write PID %1 to %2: %3")
            .arg(pid)
                .arg(procsFile, f.errorString());
        }
        return false;
    }
    return true;
}

QJsonObject ruleToJson(const AppBlockRuleInfo& r)
{
    QJsonObject o;
    o[QStringLiteral("appName")] = r.appName;
    o[QStringLiteral("safeName")] = r.safeName;
    o[QStringLiteral("mode")] = modeToString(r.mode);
    o[QStringLiteral("cgroupRelativePath")] = r.cgroupRelativePath;
    o[QStringLiteral("cgroupAbsolutePath")] = r.cgroupAbsolutePath;
    return o;
}

AppBlockRuleInfo ruleFromJson(const QJsonObject& o)
{
    AppBlockRuleInfo r;
    r.appName = o.value(QStringLiteral("appName")).toString();
    r.safeName = o.value(QStringLiteral("safeName")).toString();
    r.mode = modeFromString(o.value(QStringLiteral("mode")).toString());
    r.cgroupRelativePath = o.value(QStringLiteral("cgroupRelativePath")).toString();
    if (r.cgroupRelativePath.isEmpty() && !r.safeName.isEmpty())
        r.cgroupRelativePath = cgroupRelPathForSafeName(r.safeName);
    r.cgroupAbsolutePath = cgroupAbsPathForRelPath(r.cgroupRelativePath);
    r.currentPids = cgroupCurrentPids(r.cgroupRelativePath);
    return r;
}

QList<AppBlockRuleInfo> loadState(QString* errorOut)
{
    QList<AppBlockRuleInfo> rules;
    QFile f(QString::fromLatin1(kStateFile));
    if (!f.exists()) return rules;
    if (!f.open(QIODevice::ReadOnly | QIODevice::Text)) {
        if (errorOut) *errorOut = QStringLiteral("Could not open %1: %2").arg(QString::fromLatin1(kStateFile), f.errorString());
        return rules;
    }

    const QJsonDocument doc = QJsonDocument::fromJson(f.readAll());
    if (!doc.isObject()) {
        if (errorOut) *errorOut = QStringLiteral("Bad app-block state file: root is not an object.");
        return rules;
    }

    const QJsonArray arr = doc.object().value(QStringLiteral("rules")).toArray();
    for (const QJsonValue& v : arr) {
        if (!v.isObject()) continue;
        AppBlockRuleInfo r = ruleFromJson(v.toObject());
        if (r.appName.trimmed().isEmpty()) continue;
        if (r.safeName.trimmed().isEmpty()) r.safeName = safeNameForApp(r.appName);
        if (r.cgroupRelativePath.trimmed().isEmpty()) r.cgroupRelativePath = cgroupRelPathForSafeName(r.safeName);
        r.cgroupAbsolutePath = cgroupAbsPathForRelPath(r.cgroupRelativePath);
        r.currentPids = cgroupCurrentPids(r.cgroupRelativePath);
        rules.push_back(r);
    }
    return rules;
}

bool saveState(const QList<AppBlockRuleInfo>& rules, QString* errorOut)
{
    if (!ensureRuntimeDir(errorOut)) return false;

    QJsonArray arr;
    for (const AppBlockRuleInfo& r : rules) arr.push_back(ruleToJson(r));

    QJsonObject root;
    root[QStringLiteral("version")] = 1;
    root[QStringLiteral("updatedAtUtc")] = QDateTime::currentDateTimeUtc().toString(Qt::ISODate);
    root[QStringLiteral("rules")] = arr;

    QFile f(QString::fromLatin1(kStateFile));
    if (!f.open(QIODevice::WriteOnly | QIODevice::Text | QIODevice::Truncate)) {
        if (errorOut) *errorOut = QStringLiteral("Could not write %1: %2").arg(QString::fromLatin1(kStateFile), f.errorString());
        return false;
    }
    f.write(QJsonDocument(root).toJson(QJsonDocument::Indented));
    return true;
}

QString nftExecutable()
{
    QString nft = QStandardPaths::findExecutable(QStringLiteral("nft"));
    if (!nft.isEmpty()) return nft;
    if (QFileInfo::exists(QStringLiteral("/usr/sbin/nft"))) return QStringLiteral("/usr/sbin/nft");
    if (QFileInfo::exists(QStringLiteral("/usr/bin/nft"))) return QStringLiteral("/usr/bin/nft");
    return QString();
}

bool runNft(const QStringList& args,
            const QString& stdinText,
            QString* stdoutOut,
            QString* stderrOut,
            bool allowFailure = false)
{
    const QString nft = nftExecutable();
    if (nft.isEmpty()) {
        if (stderrOut) *stderrOut = QStringLiteral("Could not find nft executable. Install nftables.");
        return false;
    }

    QProcess proc;
    proc.start(nft, args);
    if (!proc.waitForStarted(5000)) {
        if (stderrOut) *stderrOut = QStringLiteral("Could not start nft: %1").arg(proc.errorString());
        return false;
    }

    if (!stdinText.isEmpty()) {
        proc.write(stdinText.toUtf8());
    }
    proc.closeWriteChannel();

    if (!proc.waitForFinished(10000)) {
        proc.kill();
        proc.waitForFinished(1000);
        if (stderrOut) *stderrOut = QStringLiteral("nft timed out.");
        return false;
    }

    const QString out = QString::fromUtf8(proc.readAllStandardOutput());
    const QString err = QString::fromUtf8(proc.readAllStandardError());
    if (stdoutOut) *stdoutOut = out;
    if (stderrOut) *stderrOut = err;

    if (proc.exitStatus() == QProcess::NormalExit && proc.exitCode() == 0) return true;
    return allowFailure;
}

void deleteNftTableBestEffort()
{
    QString out, err;
    runNft(QStringList{QStringLiteral("delete"), QStringLiteral("table"), QString::fromLatin1(kNftFamily), QString::fromLatin1(kNftTable)},
           QString(), &out, &err, true);
}

QString nftRulesetForRules(const QList<AppBlockRuleInfo>& rules)
{
    QString s;
    QTextStream ts(&s);
    ts << "table " << kNftFamily << " " << kNftTable << " {\n";
    ts << "    chain " << kNftChain << " {\n";
    ts << "        type filter hook output priority 0; policy accept;\n";

    for (const AppBlockRuleInfo& r : rules) {
        const QString path = jsonEscapeForNftString(r.cgroupRelativePath);
        const QString tag = jsonEscapeForNftString(r.safeName);

        ts << "        socket cgroupv2 level 3 \"" << path << "\" oifname \"lo\" accept comment \"netoptimizer:appblock:" << tag << ":loopback\"\n";

        if (r.mode == AppBlockMode::AllowLanOnly) {
            ts << "        socket cgroupv2 level 3 \"" << path << "\" ip daddr { 10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16 } accept comment \"netoptimizer:appblock:" << tag << ":lan4\"\n";
            ts << "        socket cgroupv2 level 3 \"" << path << "\" ip6 daddr { fc00::/7, fe80::/10 } accept comment \"netoptimizer:appblock:" << tag << ":lan6\"\n";
        }

        ts << "        socket cgroupv2 level 3 \"" << path << "\" drop comment \"netoptimizer:appblock:" << tag << ":drop\"\n";
    }

    ts << "    }\n";
    ts << "}\n";
    return s;
}

bool rebuildNftRules(const QList<AppBlockRuleInfo>& rules, QString* errorOut)
{
    deleteNftTableBestEffort();
    if (rules.isEmpty()) return true;

    const QString nftText = nftRulesetForRules(rules);
    QString out, err;
    if (!runNft(QStringList{QStringLiteral("-f"), QStringLiteral("-")}, nftText, &out, &err, false)) {
        if (errorOut) {
            *errorOut = QStringLiteral("Failed to apply nftables app-block table.\n%1\nRuleset attempted:\n%2")
            .arg(err.trimmed(), nftText);
        }
        return false;
    }
    return true;
}

QJsonArray pidsToJsonArray(const QList<qint64>& pids)
{
    QJsonArray arr;
    for (qint64 pid : pids) arr.push_back(QString::number(pid));
    return arr;
}

QJsonObject ruleStatusToJson(const AppBlockRuleInfo& r)
{
    QJsonObject o;
    o[QStringLiteral("appName")] = r.appName;
    o[QStringLiteral("safeName")] = r.safeName;
    o[QStringLiteral("mode")] = modeToString(r.mode);
    o[QStringLiteral("cgroupRelativePath")] = r.cgroupRelativePath;
    o[QStringLiteral("cgroupAbsolutePath")] = r.cgroupAbsolutePath;
    o[QStringLiteral("currentPids")] = pidsToJsonArray(r.currentPids);
    o[QStringLiteral("currentPidCount")] = r.currentPids.size();
    return o;
}

bool removeFileIfExists(const QString& path, QString* errorOut)
{
    QFile f(path);
    if (!f.exists()) return true;
    if (f.remove()) return true;
    if (errorOut) *errorOut = QStringLiteral("Could not remove %1: %2").arg(path, f.errorString());
    return false;
}

void removeEmptyCgroupDirsBestEffort()
{
    // Only removes empty cgroups. If processes are still inside, rmdir will fail and we leave it alone.
    QDir apps(QStringLiteral("%1/netoptimizer/apps").arg(QString::fromLatin1(kCgroupRoot)));
    if (apps.exists()) {
        const QFileInfoList dirs = apps.entryInfoList(QDir::Dirs | QDir::NoDotAndDotDot);
        for (const QFileInfo& fi : dirs) {
            QDir().rmdir(fi.absoluteFilePath());
        }
    }
    QDir().rmdir(QStringLiteral("%1/netoptimizer/apps").arg(QString::fromLatin1(kCgroupRoot)));
    QDir().rmdir(QStringLiteral("%1/netoptimizer").arg(QString::fromLatin1(kCgroupRoot)));
}

} // namespace

bool parseAppBlockMode(const QString& text, AppBlockMode* out, QString* errorOut)
{
    const QString v = text.trimmed().toLower();
    if (v.isEmpty() || v == QLatin1String("block") || v == QLatin1String("block-internet") ||
        v == QLatin1String("block_internet") || v == QLatin1String("internet")) {
        if (out) *out = AppBlockMode::BlockInternet;
        return true;
    }
    if (v == QLatin1String("lan") || v == QLatin1String("allow-lan") || v == QLatin1String("allow_lan") ||
        v == QLatin1String("lan-only") || v == QLatin1String("lan_only")) {
        if (out) *out = AppBlockMode::AllowLanOnly;
        return true;
    }
    if (errorOut) *errorOut = QStringLiteral("Unknown app-block mode '%1'. Use: block | lan").arg(text);
    return false;
}

QString appBlockModeName(AppBlockMode mode)
{
    return modeToString(mode);
}

bool appBlockAdd(const AppBlockAddConfig& cfg, QString* infoOut, QString* errorOut)
{
    if (!requireRootForWrite(errorOut)) return false;
    if (!ensureRuntimeDir(errorOut)) return false;

    const QString appName = cfg.appName.trimmed();
    if (appName.isEmpty()) {
        if (errorOut) *errorOut = QStringLiteral("--app-name is required.");
        return false;
    }

    const QString safeName = safeNameForApp(appName);
    const QString relPath = cgroupRelPathForSafeName(safeName);
    if (!ensureCgroupPath(relPath, errorOut)) return false;

    for (qint64 pid : cfg.pids) {
        if (!movePidToCgroup(pid, relPath, errorOut)) return false;
    }

    QString loadErr;
    QList<AppBlockRuleInfo> rules = loadState(&loadErr);
    if (!loadErr.isEmpty()) {
        if (errorOut) *errorOut = loadErr;
        return false;
    }

    AppBlockRuleInfo rule;
    rule.appName = appName;
    rule.safeName = safeName;
    rule.mode = cfg.mode;
    rule.cgroupRelativePath = relPath;
    rule.cgroupAbsolutePath = cgroupAbsPathForRelPath(relPath);
    rule.currentPids = cgroupCurrentPids(relPath);

    bool replaced = false;
    for (AppBlockRuleInfo& existing : rules) {
        if (existing.safeName == safeName) {
            existing = rule;
            replaced = true;
            break;
        }
    }
    if (!replaced) rules.push_back(rule);

    if (!saveState(rules, errorOut)) return false;
    if (!rebuildNftRules(rules, errorOut)) return false;

    if (infoOut) {
        QTextStream ts(infoOut);
        ts << "App block rule " << (replaced ? "updated" : "added") << ".\n";
        ts << "  app: " << rule.appName << "\n";
        ts << "  mode: " << modeToString(rule.mode) << "\n";
        ts << "  cgroup: " << rule.cgroupAbsolutePath << "\n";
        ts << "  current pids: ";
        if (rule.currentPids.isEmpty()) ts << "(none)";
        else {
            for (int i = 0; i < rule.currentPids.size(); ++i) {
                if (i) ts << ",";
                ts << rule.currentPids[i];
            }
        }
        ts << "\n";
    }
    return true;
}

bool appBlockRemove(const QString& appName, QString* infoOut, QString* errorOut)
{
    if (!requireRootForWrite(errorOut)) return false;

    const QString safeName = safeNameForApp(appName.trimmed());
    QString loadErr;
    QList<AppBlockRuleInfo> rules = loadState(&loadErr);
    if (!loadErr.isEmpty()) {
        if (errorOut) *errorOut = loadErr;
        return false;
    }

    bool removed = false;
    QList<AppBlockRuleInfo> kept;
    AppBlockRuleInfo removedRule;
    for (const AppBlockRuleInfo& r : rules) {
        if (r.safeName == safeName || r.appName == appName.trimmed()) {
            removed = true;
            removedRule = r;
            continue;
        }
        kept.push_back(r);
    }

    if (!removed) {
        if (errorOut) *errorOut = QStringLiteral("No app-block rule found for '%1'.").arg(appName);
        return false;
    }

    if (!saveState(kept, errorOut)) return false;
    if (!rebuildNftRules(kept, errorOut)) return false;

    // Best effort: remove cgroup if empty. Running processes keep the cgroup directory alive.
    if (cgroupCurrentPids(removedRule.cgroupRelativePath).isEmpty()) {
        QDir().rmdir(removedRule.cgroupAbsolutePath);
    }
    removeEmptyCgroupDirsBestEffort();

    if (infoOut) {
        QTextStream ts(infoOut);
        ts << "Removed app block rule for: " << removedRule.appName << "\n";
        ts << "Traffic is unblocked because the nftables rule was removed.\n";
    }
    return true;
}

bool appBlockClear(QString* infoOut, QString* errorOut)
{
    if (!requireRootForWrite(errorOut)) return false;
    deleteNftTableBestEffort();
    if (!removeFileIfExists(QString::fromLatin1(kStateFile), errorOut)) return false;
    removeEmptyCgroupDirsBestEffort();
    if (infoOut) *infoOut = QStringLiteral("Cleared NetOptimizer app-block nftables rules and runtime state.\n");
    return true;
}

bool appBlockStatusText(QString* textOut, QString* errorOut)
{
    QString loadErr;
    QList<AppBlockRuleInfo> rules = loadState(&loadErr);
    if (!loadErr.isEmpty()) {
        if (errorOut) *errorOut = loadErr;
        return false;
    }

    QString nftOut, nftErr;
    runNft(QStringList{QStringLiteral("list"), QStringLiteral("table"), QString::fromLatin1(kNftFamily), QString::fromLatin1(kNftTable)},
           QString(), &nftOut, &nftErr, true);

    QString text;
    QTextStream ts(&text);
    ts << "App block status\n";
    ts << "  state: " << kStateFile << "\n";
    ts << "  nft table: " << kNftFamily << " " << kNftTable << "\n";
    ts << "  rules: " << rules.size() << "\n\n";

    for (const AppBlockRuleInfo& r0 : rules) {
        AppBlockRuleInfo r = r0;
        r.currentPids = cgroupCurrentPids(r.cgroupRelativePath);
        ts << "- " << r.appName << "\n";
        ts << "    mode: " << modeToString(r.mode) << "\n";
        ts << "    cgroup: " << r.cgroupAbsolutePath << "\n";
        ts << "    pids: ";
        if (r.currentPids.isEmpty()) ts << "(none)";
        else {
            for (int i = 0; i < r.currentPids.size(); ++i) {
                if (i) ts << ",";
                ts << r.currentPids[i];
            }
        }
        ts << "\n";
    }

    if (!nftOut.trimmed().isEmpty()) {
        ts << "\n--- nft table ---\n" << nftOut;
    } else if (!nftErr.trimmed().isEmpty()) {
        ts << "\n--- nft table ---\n" << nftErr;
    }

    if (textOut) *textOut = text;
    return true;
}

bool appBlockStatusJson(QString* jsonOut, QString* errorOut)
{
    QString loadErr;
    QList<AppBlockRuleInfo> rules = loadState(&loadErr);
    if (!loadErr.isEmpty()) {
        if (errorOut) *errorOut = loadErr;
        return false;
    }

    QJsonArray arr;
    for (AppBlockRuleInfo r : rules) {
        r.currentPids = cgroupCurrentPids(r.cgroupRelativePath);
        arr.push_back(ruleStatusToJson(r));
    }

    QJsonObject root;
    root[QStringLiteral("ok")] = true;
    root[QStringLiteral("stateFile")] = QString::fromLatin1(kStateFile);
    root[QStringLiteral("nftFamily")] = QString::fromLatin1(kNftFamily);
    root[QStringLiteral("nftTable")] = QString::fromLatin1(kNftTable);
    root[QStringLiteral("rules")] = arr;

    if (jsonOut) *jsonOut = QString::fromUtf8(QJsonDocument(root).toJson(QJsonDocument::Indented));
    return true;
}
