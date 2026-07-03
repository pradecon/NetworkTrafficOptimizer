// appblock.h - NetOpHelper application network blocking backend
//
// First backend version:
// - Uses cgroup v2 as the application identity.
// - Installs nftables rules in a private "inet netoptimizer" table.
// - Keeps runtime state under /run/netoptimizer/appblock_state.json.
//
// This intentionally stays separate from probePortService:
// probePortService discovers apps/processes; NetOpHelper enforces policy.

#pragma once

#include <QString>
#include <QList>
#include <QtGlobal>

// Block modes supported by the first implementation.
enum class AppBlockMode {
    BlockInternet = 0, // allow loopback, drop everything else
    AllowLanOnly  = 1  // allow loopback + RFC1918/ULA/link-local, drop internet
};

struct AppBlockAddConfig {
    QString appName;
    QList<qint64> pids;          // optional but recommended for already-running apps
    AppBlockMode mode = AppBlockMode::BlockInternet;
};

struct AppBlockRuleInfo {
    QString appName;
    QString safeName;
    AppBlockMode mode = AppBlockMode::BlockInternet;
    QString cgroupRelativePath;  // e.g. netoptimizer/apps/firefox-a1b2c3d4
    QString cgroupAbsolutePath;  // e.g. /sys/fs/cgroup/netoptimizer/apps/firefox-a1b2c3d4
    QList<qint64> currentPids;
};

bool parseAppBlockMode(const QString& text, AppBlockMode* out, QString* errorOut);
QString appBlockModeName(AppBlockMode mode);

// Adds/updates an app-block rule. If pids are provided, moves those processes into
// the rule's cgroup before rebuilding nftables rules.
bool appBlockAdd(const AppBlockAddConfig& cfg, QString* infoOut, QString* errorOut);

// Removes a rule from nftables/state. It does not forcibly move existing processes
// out of their cgroup; removing the rule is enough to unblock their traffic.
bool appBlockRemove(const QString& appName, QString* infoOut, QString* errorOut);

// Deletes NetOptimizer's private nftables table and runtime state.
bool appBlockClear(QString* infoOut, QString* errorOut);

// Human-readable and JSON status outputs.
bool appBlockStatusText(QString* textOut, QString* errorOut);
bool appBlockStatusJson(QString* jsonOut, QString* errorOut);
